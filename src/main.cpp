#include "vuln_ripple/graph.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void printComponents(const std::vector<std::string>& components) {
    if (components.empty()) {
        std::cout << "No affected components.\n";
        return;
    }
    for (std::size_t i = 0; i < components.size(); ++i) {
        std::cout << (i + 1) << ". " << components[i] << '\n';
    }
}

std::string chooseComponent(const vuln_ripple::DependencyGraph& graph) {
    const auto& components = graph.components();
    std::cout << "Select a component:\n";
    for (std::size_t i = 0; i < components.size(); ++i) {
        std::cout << (i + 1) << ". " << components[i] << '\n';
    }
    std::cout << "> ";

    std::size_t choice = 0;
    if (!(std::cin >> choice) || choice == 0 || choice > components.size()) {
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        throw std::invalid_argument("invalid component selection");
    }
    return components[choice - 1];
}

}  // namespace

int main() {
    const auto graph = vuln_ripple::makeSampleGraph();
    std::cout << "Vuln Ripple — software supply-chain analysis\n";

    while (true) {
        std::cout << "\n1. View dependency graph\n"
                     "2. Trace vulnerability propagation (BFS)\n"
                     "3. Build remediation plan (topological order)\n"
                     "4. Analyze downstream impact\n"
                     "0. Exit\n> ";
        int action = -1;
        if (!(std::cin >> action)) {
            break;
        }
        if (action == 0) {
            break;
        }

        try {
            if (action == 1) {
                graph.render(std::cout, chooseComponent(graph));
            } else if (action == 2 || action == 3 || action == 4) {
                const auto vulnerable = chooseComponent(graph);
                if (action == 2) {
                    const auto result = graph.tracePropagation(vulnerable);
                    std::cout << "Propagation order (BFS):\n";
                    for (const auto& name : result.components) {
                        std::cout << "  " << name << " (level " << result.distance.at(name) << ")\n";
                    }
                } else if (action == 3) {
                    std::cout << "Remediate in dependency-first order:\n";
                    printComponents(graph.remediationPlan(vulnerable));
                } else {
                    const auto impacted = graph.impactAnalysis(vulnerable);
                    std::cout << impacted.size() << " downstream component(s) affected:\n";
                    printComponents(impacted);
                }
            } else {
                std::cout << "Choose an option from 0 to 4.\n";
            }
        } catch (const std::exception& error) {
            std::cout << "Unable to complete analysis: " << error.what() << '\n';
        }
    }
}
