use crate::dataflow::graph::{DataflowEdge, DataflowGraph};
use crate::dataflow::types::*;
use crate::graph::AetherGraph;
use std::collections::{HashMap, HashSet, VecDeque};

const MAX_TAINT_DEPTH: usize = 32;

/// Returns `Some(sanitizer_name)` if `edge` neutralizes `sink_cwe`, or `None` otherwise.
fn edge_effective_sanitizer<'a>(
    dfg: &DataflowGraph,
    edge: &'a DataflowEdge,
    sink_cwe: &str,
) -> Option<&'a str> {
    let candidate_name = edge.sanitizer_name.as_deref().or(match &edge.step_kind {
        TaintStepKind::SanitizerCall { sanitizer_name, .. } => Some(sanitizer_name.as_str()),
        _ => None,
    });

    if let Some(s_name) = candidate_name {
        if dfg.is_sanitizer_effective(s_name, sink_cwe) {
            return Some(s_name);
        }
        if let TaintStepKind::SanitizerCall { ref cwe_targeted, .. } = edge.step_kind {
            let in_catalog = dfg.sanitizers.iter().any(|r| r.name == s_name);
            if !in_catalog && cwe_matches(cwe_targeted, sink_cwe) {
                return Some(s_name);
            }
        }
        None
    } else if edge.is_sanitizer {
        Some("generic_sanitizer")
    } else {
        None
    }
}

/// Executes dataflow taint propagation across all sources and sinks in the given DataflowGraph
/// in polynomial O(V + E) time per reachable (source, sink) pair via two bounded BFS passes.
pub fn execute_track_dataflow(dfg: &DataflowGraph) -> Vec<TaintFlowTrace> {
    let mut traces = Vec::new();
    if dfg.sources.is_empty() || dfg.sinks.is_empty() {
        return traces;
    }

    // Intern scoped_ids into dense integer indices to avoid String cloning/hashing inside BFS.
    let mut id_to_idx: HashMap<String, usize> =
        HashMap::with_capacity(dfg.nodes.len() + dfg.edges.len() * 2);
    let mut intern = |id: String| -> usize {
        if let Some(&idx) = id_to_idx.get(&id) {
            idx
        } else {
            let idx = id_to_idx.len();
            id_to_idx.insert(id, idx);
            idx
        }
    };

    let mut edge_from: Vec<usize> = Vec::with_capacity(dfg.edges.len());
    let mut edge_to: Vec<usize> = Vec::with_capacity(dfg.edges.len());
    for edge in &dfg.edges {
        edge_from.push(intern(edge.from_var.scoped_id()));
        edge_to.push(intern(edge.to_var.scoped_id()));
    }
    let source_ids: Vec<usize> = dfg
        .sources
        .iter()
        .map(|s| intern(s.var.scoped_id()))
        .collect();
    let sink_ids: Vec<usize> = dfg
        .sinks
        .iter()
        .map(|s| intern(s.var.scoped_id()))
        .collect();

    let num_nodes = id_to_idx.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); num_nodes];
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); num_nodes];
    for e_idx in 0..dfg.edges.len() {
        let u = edge_from[e_idx];
        let v = edge_to[e_idx];
        adj[u].push(e_idx);
        rev_adj[v].push(u);
    }

    // Cache shortest reverse distance to each sink within MAX_TAINT_DEPTH hops.
    let mut rev_dist_cache: HashMap<usize, HashMap<usize, u8>> = HashMap::new();
    let mut visited_stamp: Vec<u32> = vec![0; num_nodes];
    let mut stamp: u32 = 0;
    let mut parent_node: Vec<usize> = vec![usize::MAX; num_nodes];
    let mut parent_edge: Vec<usize> = vec![usize::MAX; num_nodes];
    let mut queue: VecDeque<(usize, u8)> = VecDeque::new();

    for (src_pos, source) in dfg.sources.iter().enumerate() {
        let src_idx = source_ids[src_pos];
        for (sink_pos, sink) in dfg.sinks.iter().enumerate() {
            if !cwe_matches(&source.cwe, &sink.cwe) {
                continue;
            }
            let dst_idx = sink_ids[sink_pos];

            if src_idx == dst_idx {
                traces.push(TaintFlowTrace::new(
                    source.clone(),
                    sink.clone(),
                    Vec::new(),
                    false,
                    Vec::new(),
                ));
                continue;
            }

            let dist_to_dst = rev_dist_cache.entry(dst_idx).or_insert_with(|| {
                let mut dists = HashMap::new();
                let mut r_queue = VecDeque::new();
                dists.insert(dst_idx, 0u8);
                r_queue.push_back((dst_idx, 0u8));
                while let Some((cur, d)) = r_queue.pop_front() {
                    if d as usize >= MAX_TAINT_DEPTH {
                        continue;
                    }
                    for &pred in &rev_adj[cur] {
                        if !dists.contains_key(&pred) {
                            let nd = d + 1;
                            dists.insert(pred, nd);
                            r_queue.push_back((pred, nd));
                        }
                    }
                }
                dists
            });

            if !dist_to_dst.contains_key(&src_idx) {
                continue;
            }

            // Pass 1: Shortest unsanitized simple path (strictly O(V + E) via BFS)
            let unsanitized_edge_indices = bfs_shortest_path(
                src_idx,
                dst_idx,
                &adj,
                &edge_to,
                dist_to_dst,
                &mut visited_stamp,
                &mut stamp,
                &mut parent_node,
                &mut parent_edge,
                &mut queue,
                |e_idx| edge_effective_sanitizer(dfg, &dfg.edges[e_idx], &sink.cwe).is_none(),
            );

            if let Some(edge_indices) = unsanitized_edge_indices {
                let path_refs: Vec<&DataflowEdge> =
                    edge_indices.iter().map(|&i| &dfg.edges[i]).collect();
                let steps = edges_to_steps(&path_refs);
                traces.push(TaintFlowTrace::new(
                    source.clone(),
                    sink.clone(),
                    steps,
                    false,
                    Vec::new(),
                ));
                continue;
            }

            // Pass 2: No unsanitized path exists within MAX_TAINT_DEPTH; find shortest sanitized path
            if let Some(edge_indices) = bfs_shortest_path(
                src_idx,
                dst_idx,
                &adj,
                &edge_to,
                dist_to_dst,
                &mut visited_stamp,
                &mut stamp,
                &mut parent_node,
                &mut parent_edge,
                &mut queue,
                |_| true,
            ) {
                let mut path_refs: Vec<&DataflowEdge> = Vec::with_capacity(edge_indices.len());
                let mut sanitizers_applied: Vec<String> = Vec::new();
                for &e_idx in &edge_indices {
                    let edge = &dfg.edges[e_idx];
                    path_refs.push(edge);
                    if let Some(name) = edge_effective_sanitizer(dfg, edge, &sink.cwe) {
                        let name_s = name.to_string();
                        if !sanitizers_applied.contains(&name_s) {
                            sanitizers_applied.push(name_s);
                        }
                    }
                }
                let is_sanitized = !sanitizers_applied.is_empty();
                let steps = edges_to_steps(&path_refs);
                traces.push(TaintFlowTrace::new(
                    source.clone(),
                    sink.clone(),
                    steps,
                    is_sanitized,
                    sanitizers_applied,
                ));
            }
        }
    }

    traces
}

#[allow(clippy::too_many_arguments)]
fn bfs_shortest_path<F>(
    src_idx: usize,
    dst_idx: usize,
    adj: &[Vec<usize>],
    edge_to: &[usize],
    dist_to_dst: &HashMap<usize, u8>,
    visited_stamp: &mut [u32],
    stamp: &mut u32,
    parent_node: &mut [usize],
    parent_edge: &mut [usize],
    queue: &mut VecDeque<(usize, u8)>,
    allow_edge: F,
) -> Option<Vec<usize>>
where
    F: Fn(usize) -> bool,
{
    if *stamp == u32::MAX {
        visited_stamp.fill(0);
        *stamp = 1;
    } else {
        *stamp += 1;
    }
    let cur_stamp = *stamp;

    queue.clear();
    visited_stamp[src_idx] = cur_stamp;
    queue.push_back((src_idx, 0));

    while let Some((cur, depth)) = queue.pop_front() {
        if depth as usize >= MAX_TAINT_DEPTH {
            continue;
        }
        let next_depth = depth + 1;
        for &e_idx in &adj[cur] {
            let next_idx = edge_to[e_idx];
            if visited_stamp[next_idx] == cur_stamp {
                continue;
            }
            let Some(&rem) = dist_to_dst.get(&next_idx) else {
                continue;
            };
            if next_depth as usize + rem as usize > MAX_TAINT_DEPTH {
                continue;
            }
            if !allow_edge(e_idx) {
                continue;
            }

            visited_stamp[next_idx] = cur_stamp;
            parent_node[next_idx] = cur;
            parent_edge[next_idx] = e_idx;

            if next_idx == dst_idx {
                let mut rev_edges = Vec::new();
                let mut walk = dst_idx;
                while walk != src_idx {
                    rev_edges.push(parent_edge[walk]);
                    walk = parent_node[walk];
                }
                rev_edges.reverse();
                return Some(rev_edges);
            }
            queue.push_back((next_idx, next_depth));
        }
    }

    None
}

/// Helper function to perform depth-bounded DFS finding all simple paths
#[allow(dead_code)]
pub fn find_paths_dfs<'a>(
    current_node: &str,
    target_node: &str,
    adj: &HashMap<String, Vec<&'a DataflowEdge>>,
    visited: &mut HashSet<String>,
    current_path: &mut Vec<&'a DataflowEdge>,
    all_paths: &mut Vec<Vec<&'a DataflowEdge>>,
    max_depth: usize,
) {
    if all_paths.len() >= 64 {
        return;
    }

    if current_node == target_node {
        all_paths.push(current_path.clone());
        return;
    }

    if current_path.len() >= max_depth {
        return;
    }

    if let Some(out_edges) = adj.get(current_node) {
        for edge in out_edges {
            if all_paths.len() >= 64 {
                break;
            }
            let next_node = edge.to_var.scoped_id();
            if !visited.contains(&next_node) {
                visited.insert(next_node.clone());
                current_path.push(edge);

                find_paths_dfs(
                    &next_node,
                    target_node,
                    adj,
                    visited,
                    current_path,
                    all_paths,
                    max_depth,
                );

                current_path.pop();
                visited.remove(&next_node);
            }
        }
    }
}

/// Converts a slice of DataflowEdges into 1-indexed TaintStep records
pub fn edges_to_steps(edges: &[&DataflowEdge]) -> Vec<TaintStep> {
    edges
        .iter()
        .enumerate()
        .map(|(idx, edge)| {
            TaintStep::new(
                idx + 1,
                edge.from_var.clone(),
                edge.to_var.clone(),
                edge.step_kind.clone(),
                edge.line,
                edge.is_sanitizer,
                edge.sanitizer_name.clone(),
            )
        })
        .collect()
}

/// Primary public entry point for dataflow taint tracking across sources and sinks.
pub fn track_dataflow(
    graph: &AetherGraph,
    sources: &[TaintSource],
    sinks: &[TaintSink],
    sanitizers: &[SanitizerRule],
) -> Vec<TaintFlowTrace> {
    let mut dfg = if let Some(ref existing) = graph.dataflow_graph {
        existing.clone()
    } else {
        DataflowGraph::new()
    };

    for s in sources {
        dfg.add_source(s.clone());
    }
    for s in sinks {
        dfg.add_sink(s.clone());
    }
    for r in sanitizers {
        dfg.add_sanitizer(r.clone());
    }

    dfg.track_dataflow()
}
