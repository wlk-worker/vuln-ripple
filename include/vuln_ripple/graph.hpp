#pragma once

#include <cstddef>
#include <iosfwd>
#include <string>
#include <unordered_map>
#include <vector>

namespace vuln_ripple {

struct PropagationResult {
    std::vector<std::string> components;
    std::unordered_map<std::string, std::size_t> distance;
};

class DependencyGraph {
public:
    void addComponent(const std::string& name);
    void addDependency(const std::string& dependency, const std::string& dependent);

    const std::vector<std::string>& components() const noexcept;
    PropagationResult tracePropagation(const std::string& vulnerable) const;
    std::vector<std::string> remediationPlan(const std::string& vulnerable) const;
    std::vector<std::string> impactAnalysis(const std::string& vulnerable) const;
    void render(std::ostream& output, const std::string& vulnerable = {}) const;

private:
    std::size_t indexOf(const std::string& name) const;

    std::vector<std::string> names_;
    std::unordered_map<std::string, std::size_t> indices_;
    std::vector<std::vector<std::size_t>> dependents_;
};

DependencyGraph makeSampleGraph();

}  // namespace vuln_ripple
