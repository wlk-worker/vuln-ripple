#include "vuln_ripple/graph.hpp"

#include <algorithm>
#include <ostream>
#include <queue>
#include <stdexcept>

namespace vuln_ripple {

void DependencyGraph::addComponent(const std::string& name) {
    if (name.empty()) {
        throw std::invalid_argument("component name cannot be empty");
    }
    if (indices_.count(name) != 0) {
        throw std::invalid_argument("component already exists: " + name);
    }

    indices_.emplace(name, names_.size());
    names_.push_back(name);
    dependents_.emplace_back();
}

void DependencyGraph::addDependency(const std::string& dependency, const std::string& dependent) {
    const auto from = indexOf(dependency);
    const auto to = indexOf(dependent);
    auto& edges = dependents_[from];
    if (std::find(edges.begin(), edges.end(), to) == edges.end()) {
        edges.push_back(to);
    }
}

const std::vector<std::string>& DependencyGraph::components() const noexcept {
    return names_;
}

PropagationResult DependencyGraph::tracePropagation(const std::string& vulnerable) const {
    const auto source = indexOf(vulnerable);
    PropagationResult result;
    std::vector<bool> visited(names_.size(), false);
    std::queue<std::size_t> pending;
    visited[source] = true;
    result.distance.emplace(vulnerable, 0);
    pending.push(source);

    while (!pending.empty()) {
        const auto current = pending.front();
        pending.pop();
        result.components.push_back(names_[current]);

        for (const auto dependent : dependents_[current]) {
            if (!visited[dependent]) {
                visited[dependent] = true;
                result.distance.emplace(names_[dependent], result.distance.at(names_[current]) + 1);
                pending.push(dependent);
            }
        }
    }
    return result;
}

std::vector<std::string> DependencyGraph::remediationPlan(const std::string& vulnerable) const {
    const auto propagation = tracePropagation(vulnerable);
    std::vector<bool> affected(names_.size(), false);
    std::vector<std::size_t> inDegree(names_.size(), 0);
    for (const auto& name : propagation.components) {
        affected[indices_.at(name)] = true;
    }
    for (const auto& name : propagation.components) {
        const auto from = indices_.at(name);
        for (const auto dependent : dependents_[from]) {
            if (affected[dependent]) {
                ++inDegree[dependent];
            }
        }
    }

    std::queue<std::size_t> ready;
    for (const auto& name : propagation.components) {
        const auto index = indices_.at(name);
        if (inDegree[index] == 0) {
            ready.push(index);
        }
    }

    std::vector<std::string> plan;
    while (!ready.empty()) {
        const auto current = ready.front();
        ready.pop();
        plan.push_back(names_[current]);
        for (const auto dependent : dependents_[current]) {
            if (affected[dependent] && --inDegree[dependent] == 0) {
                ready.push(dependent);
            }
        }
    }

    if (plan.size() != propagation.components.size()) {
        throw std::runtime_error("dependency cycle detected; remediation order is undefined");
    }
    return plan;
}

std::vector<std::string> DependencyGraph::impactAnalysis(const std::string& vulnerable) const {
    auto impacted = tracePropagation(vulnerable).components;
    impacted.erase(impacted.begin());
    return impacted;
}

void DependencyGraph::render(std::ostream& output, const std::string& vulnerable) const {
    PropagationResult propagation;
    if (!vulnerable.empty()) {
        propagation = tracePropagation(vulnerable);
    }

    output << "Dependency graph (dependency -> dependent)\n";
    for (std::size_t i = 0; i < names_.size(); ++i) {
        const auto& name = names_[i];
        output << "  " << name;
        if (name == vulnerable) {
            output << " [VULNERABLE]";
        } else if (propagation.distance.count(name) != 0) {
            output << " [IMPACTED]";
        }
        output << '\n';
        for (const auto dependent : dependents_[i]) {
            output << "    -> " << names_[dependent] << '\n';
        }
    }
}

std::size_t DependencyGraph::indexOf(const std::string& name) const {
    const auto found = indices_.find(name);
    if (found == indices_.end()) {
        throw std::invalid_argument("unknown component: " + name);
    }
    return found->second;
}

DependencyGraph makeSampleGraph() {
    DependencyGraph graph;
    for (const auto& name : {"openssl", "api-gateway", "auth-service", "checkout", "web-frontend", "telemetry-sdk", "monitoring"}) {
        graph.addComponent(name);
    }
    graph.addDependency("openssl", "api-gateway");
    graph.addDependency("openssl", "auth-service");
    graph.addDependency("api-gateway", "checkout");
    graph.addDependency("auth-service", "web-frontend");
    graph.addDependency("checkout", "web-frontend");
    graph.addDependency("telemetry-sdk", "monitoring");
    return graph;
}

}  // namespace vuln_ripple
