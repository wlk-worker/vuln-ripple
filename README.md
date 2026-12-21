# Vuln Ripple

A C++17 dependency-graph explorer for tracing software supply-chain vulnerability
propagation, planning dependency-first remediation, and measuring downstream
impact. Edges point from a dependency to the components that depend on it.

## Build and run

```sh
cmake -S . -B build
cmake --build build
./build/vuln-ripple
```

The interactive terminal view includes a sample dependency graph. Choose a
component to see its breadth-first propagation levels, topological remediation
order, or downstream impact. A cycle in the affected dependency graph prevents
the app from producing a remediation order.

## Test

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
```
