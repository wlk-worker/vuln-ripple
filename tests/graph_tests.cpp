#include "vuln_ripple/graph.hpp"

#include <algorithm>
#include <cassert>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

int main() {
    auto graph = vuln_ripple::makeSampleGraph();
    const auto propagation = graph.tracePropagation("openssl");
    assert((propagation.components == std::vector<std::string>{
        "openssl", "api-gateway", "auth-service", "checkout", "web-frontend"}));
    assert(propagation.distance.at("web-frontend") == 2);
    assert((graph.impactAnalysis("openssl") == std::vector<std::string>{
        "api-gateway", "auth-service", "checkout", "web-frontend"}));
    assert(graph.impactAnalysis("monitoring").empty());

    const auto plan = graph.remediationPlan("openssl");
    assert(plan.size() == 5);
    for (const auto& dependency : {"openssl", "api-gateway", "auth-service", "checkout", "web-frontend"}) {
        assert(std::find(plan.begin(), plan.end(), dependency) != plan.end());
    }
    assert(std::find(plan.begin(), plan.end(), "openssl") < std::find(plan.begin(), plan.end(), "api-gateway"));
    assert(std::find(plan.begin(), plan.end(), "api-gateway") < std::find(plan.begin(), plan.end(), "checkout"));
    assert(std::find(plan.begin(), plan.end(), "auth-service") < std::find(plan.begin(), plan.end(), "web-frontend"));

    std::ostringstream rendered;
    graph.render(rendered, "openssl");
    assert(rendered.str().find("[VULNERABLE]") != std::string::npos);
    assert(rendered.str().find("[IMPACTED]") != std::string::npos);

    vuln_ripple::DependencyGraph cyclic;
    cyclic.addComponent("a");
    cyclic.addComponent("b");
    cyclic.addDependency("a", "b");
    cyclic.addDependency("b", "a");
    bool cycleDetected = false;
    try {
        cyclic.remediationPlan("a");
    } catch (const std::runtime_error&) {
        cycleDetected = true;
    }
    assert(cycleDetected);

    bool unknownDetected = false;
    try {
        graph.tracePropagation("missing");
    } catch (const std::invalid_argument&) {
        unknownDetected = true;
    }
    assert(unknownDetected);
}
