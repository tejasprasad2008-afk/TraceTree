import networkx as nx
from typing import Dict, Any, List, Optional

# Time window (milliseconds) for creating temporal edges between events
_TEMPORAL_WINDOW_MS = 5000.0


def build_cascade_graph(
    parsed_data: Dict[str, Any],
    signature_matches: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Builds a NetworkX directed graph from the parsed strace events.

    Node types: process, network, file
    Edges carry syscall labels and severity weights.
    Nodes/edges that match a behavioral signature are tagged with
    ``signature_tags`` (a set of signature names).
    Consecutive events from the same PID within a time window get
    ``temporal`` edges with ``time_delta_ms``.

    Args:
        parsed_data: Output of ``monitor.parser.parse_strace_log()``.
        signature_matches: Optional list of matched signature dicts
            from ``monitor.signatures.match_signatures()``.  When provided,
            nodes and edges referenced by matched events are tagged.

    Returns:
        A dictionary with Cytoscape-format nodes/edges, graph stats,
        and the raw NetworkX DiGraph.
    """
    G = nx.DiGraph()
    processes = parsed_data.get("processes", {})
    parent_map = parsed_data.get("parent_map", {})
    events = parsed_data.get("events", [])

    # Build a lookup: event index → list of signature names that matched it
    sig_tags_by_event: Dict[int, set] = {}
    if signature_matches:
        for match in signature_matches:
            sig_name = match["name"]
            for evt in match.get("matched_events", []):
                # Find the event index in the original events list
                try:
                    idx = events.index(evt)
                except ValueError:
                    continue
                sig_tags_by_event.setdefault(idx, set()).add(sig_name)

    # 1. Map all processes first
    for pid, proc in processes.items():
        node_type = proc.get("type", "process")
        label = proc.get("command", f"PID:{pid}")
        node_severity = proc.get("severity", 0.0)
        proc_tags = sorted(set(proc.get("signature_tags", [])))
        node_kwargs: Dict[str, Any] = {
            "label": label,
            "type": node_type,
            "severity": node_severity,
            "signature_tags": proc_tags,
        }
        if "phase" in proc:
            node_kwargs["phase"] = proc["phase"]
        if proc.get("pre_exec_only"):
            node_kwargs["pre_exec_only"] = True
        G.add_node(pid, **node_kwargs)

    # 1b. Attach runtime-init -> post-exec process transitions
    for pid, proc in processes.items():
        exec_target = proc.get("exec_target")
        if exec_target:
            if exec_target not in G:
                G.add_node(
                    exec_target,
                    label=f"PID:{exec_target}",
                    type="process",
                    severity=0.0,
                    signature_tags=[],
                )
            G.add_edge(
                pid,
                exec_target,
                label="runtime_init_exec",
                severity=0.0,
                phase="pre_exec",
                signature_tags=[],
            )

    # 2. Attach Process-to-Process fork/clone lineage
    for child_pid, parent_pid in parent_map.items():
        if parent_pid in G and child_pid in G:
            child_type = G.nodes[child_pid].get("type")
            is_gap = (child_type == "gap")
            is_pre_exec_parent = (
                G.nodes[parent_pid].get("phase") == "pre_exec"
                or G.nodes[parent_pid].get("type") == "runtime_init"
            )
            edge_label = "telemetry_gap" if is_gap else "clone"
            if is_gap:
                edge_severity = G.nodes[child_pid].get("severity", 0.0)
            elif is_pre_exec_parent:
                edge_severity = 0.0
            else:
                edge_severity = 1.0
            child_tags = G.nodes[child_pid].get("signature_tags", [])
            edge_kwargs: Dict[str, Any] = {
                "label": edge_label,
                "severity": edge_severity,
                "signature_tags": list(child_tags),
            }
            if is_pre_exec_parent and not is_gap:
                edge_kwargs["phase"] = "pre_exec"
            G.add_edge(parent_pid, child_pid, **edge_kwargs)

    # 3. Inject syscall target nodes with severity weights and signature tags
    for evt_idx, event in enumerate(events):
        pid = event["pid"]
        target = event["target"]
        evt_type = event["type"]
        severity = event.get("severity", 0.0)
        evt_sig_tags = set(event.get("signature_tags", [])) | set(event.get("flags", []))
        tags = sorted(sig_tags_by_event.get(evt_idx, set()) | evt_sig_tags)

        if pid not in G:
            G.add_node(
                pid, label=f"PID:{pid}", type="process", severity=0.0, signature_tags=[]
            )

        if evt_type == "connect":
            node_id = f"net_{target}"
            details = event.get("details", {})
            category = (
                details.get("category", "unknown")
                if isinstance(details, dict)
                else "unknown"
            )
            risk = details.get("risk_score", 0.0) if isinstance(details, dict) else 0.0
            is_pre_exec = event.get("phase") == "pre_exec"
            existing_node = G.nodes[node_id] if node_id in G else {}
            merged_risk = max(existing_node.get("severity", 0.0), 0.0 if is_pre_exec else risk)
            node_kwargs: Dict[str, Any] = {
                "label": target,
                "type": "network",
                "severity": merged_risk,
                "destination_category": category,
                "signature_tags": sorted(set(existing_node.get("signature_tags", [])) | set(tags)),
            }
            if node_id in G:
                if "pre_exec_only" in existing_node or is_pre_exec:
                    node_kwargs["pre_exec_only"] = existing_node.get("pre_exec_only", False) and is_pre_exec
            elif is_pre_exec:
                node_kwargs["pre_exec_only"] = True
            G.add_node(node_id, **node_kwargs)
            edge_kwargs: Dict[str, Any] = {
                "label": "connect",
                "severity": 0.0 if is_pre_exec else risk,
                "signature_tags": tags,
            }
            if "phase" in event:
                edge_kwargs["phase"] = event["phase"]
            G.add_edge(pid, node_id, **edge_kwargs)

        elif evt_type == "openat":
            details = (
                event.get("details", {})
                if isinstance(event.get("details"), dict)
                else {}
            )
            is_unresolved = (
                details.get("relative_unresolved", False)
                or target.startswith("relative to fd ")
                or target.startswith("relative to cwd: ")
            )

            if is_unresolved:
                dfd_val = details.get("dfd", "unknown")
                raw_path_val = details.get(
                    "raw_path",
                    target.split(": ", 1)[-1] if ": " in target else target,
                )
                if dfd_val == -100 or target.startswith("relative to cwd: "):
                    node_id = f"relative_unresolved_cwd_{raw_path_val}"
                    label = (
                        target
                        if target.startswith("relative to cwd: ")
                        else f"relative to cwd: {raw_path_val}"
                    )
                else:
                    node_id = f"relative_unresolved_fd{dfd_val}_{raw_path_val}"
                    label = (
                        target
                        if target.startswith("relative to fd ")
                        else f"relative to fd {dfd_val}: {raw_path_val}"
                    )
                node_tags = sorted(set(tags) | {"relative_unresolved"})
                edge_tags = sorted(set(tags) | {"relative_unresolved"})
                is_pre_exec = event.get("phase") == "pre_exec"
                existing_node = G.nodes[node_id] if node_id in G else {}
                node_kwargs = {
                    "label": label,
                    "type": "relative_unresolved",
                    "severity": 0.0,
                    "signature_tags": sorted(set(existing_node.get("signature_tags", [])) | set(node_tags)),
                }
                if node_id in G:
                    if "pre_exec_only" in existing_node or is_pre_exec:
                        node_kwargs["pre_exec_only"] = existing_node.get("pre_exec_only", False) and is_pre_exec
                elif is_pre_exec:
                    node_kwargs["pre_exec_only"] = True
                G.add_node(node_id, **node_kwargs)
                edge_kwargs = {
                    "label": "openat",
                    "severity": 0.0,
                    "signature_tags": edge_tags,
                }
                if "phase" in event:
                    edge_kwargs["phase"] = event["phase"]
                G.add_edge(pid, node_id, **edge_kwargs)
            else:
                node_id = f"file_{target}"
                sensitive = details.get("sensitive", False)
                is_pre_exec = event.get("phase") == "pre_exec"
                # Ordinary reads and pre-exec runtime-init opens are observability context,
                # not workload threat evidence.
                evt_sev = 0.0 if is_pre_exec else (8.0 if sensitive else 0.0)
                existing_node = G.nodes[node_id] if node_id in G else {}
                merged_sev = max(existing_node.get("severity", 0.0), evt_sev)
                merged_tags = sorted(set(existing_node.get("signature_tags", [])) | set(tags))
                node_kwargs = {
                    "label": target,
                    "type": "file",
                    "severity": merged_sev,
                    "signature_tags": merged_tags,
                }
                if node_id in G:
                    if "pre_exec_only" in existing_node or is_pre_exec:
                        node_kwargs["pre_exec_only"] = existing_node.get("pre_exec_only", False) and is_pre_exec
                elif is_pre_exec:
                    node_kwargs["pre_exec_only"] = True
                G.add_node(node_id, **node_kwargs)
                edge_kwargs = {
                    "label": "openat",
                    "severity": evt_sev,
                    "signature_tags": tags,
                }
                if "phase" in event:
                    edge_kwargs["phase"] = event["phase"]
                G.add_edge(pid, node_id, **edge_kwargs)

        elif evt_type in ("sendto", "socket"):
            node_id = f"sock_{target}"
            is_pre_exec = event.get("phase") == "pre_exec"
            evt_sev = 0.0 if is_pre_exec else severity
            existing_node = G.nodes[node_id] if node_id in G else {}
            node_kwargs = {
                "label": target,
                "type": "network",
                "severity": max(existing_node.get("severity", 0.0), evt_sev),
                "signature_tags": sorted(set(existing_node.get("signature_tags", [])) | set(tags)),
            }
            if node_id in G:
                if "pre_exec_only" in existing_node or is_pre_exec:
                    node_kwargs["pre_exec_only"] = existing_node.get("pre_exec_only", False) and is_pre_exec
            elif is_pre_exec:
                node_kwargs["pre_exec_only"] = True
            G.add_node(node_id, **node_kwargs)
            edge_kwargs = {
                "label": evt_type,
                "severity": evt_sev,
                "signature_tags": tags,
            }
            if "phase" in event:
                edge_kwargs["phase"] = event["phase"]
            G.add_edge(pid, node_id, **edge_kwargs)

        elif evt_type in (
            "execve",
            "dup2",
            "mmap",
            "mprotect",
            "chmod",
            "unlink",
            "unlinkat",
            "read",
            "write",
            "getaddrinfo",
            "getuid",
            "geteuid",
            "getcwd",
            "pipe",
            "pipe2",
            "clone",
            "fork",
            "vfork",
            "exit",
        ):
            node_id = f"{evt_type}_{pid}_{target[:40]}"
            is_pre_exec = event.get("phase") == "pre_exec"
            evt_sev = 0.0 if is_pre_exec else severity
            existing_node = G.nodes[node_id] if node_id in G else {}
            node_kwargs = {
                "label": target,
                "type": evt_type,
                "severity": max(existing_node.get("severity", 0.0), evt_sev),
                "signature_tags": sorted(set(existing_node.get("signature_tags", [])) | set(tags)),
            }
            if node_id in G:
                if "pre_exec_only" in existing_node or is_pre_exec:
                    node_kwargs["pre_exec_only"] = existing_node.get("pre_exec_only", False) and is_pre_exec
            elif is_pre_exec:
                node_kwargs["pre_exec_only"] = True
            G.add_node(node_id, **node_kwargs)
            edge_kwargs = {
                "label": evt_type,
                "severity": evt_sev,
                "signature_tags": tags,
            }
            if "phase" in event:
                edge_kwargs["phase"] = event["phase"]
            G.add_edge(pid, node_id, **edge_kwargs)

    # Mark stub process nodes created solely by pre_exec forks (no workload events of their own)
    exec_targets = {
        proc.get("exec_target")
        for proc in processes.values()
        if proc.get("exec_target")
    }
    for n, d in list(G.nodes(data=True)):
        if (
            d.get("type") == "process"
            and n not in exec_targets
            and G.in_degree(n) > 0
        ):
            in_edges = list(G.in_edges(n, data=True))
            out_edges = list(G.out_edges(n, data=True))
            if (
                all(ed.get("phase") == "pre_exec" for _, _, ed in in_edges)
                and all(ed.get("phase") == "pre_exec" for _, _, ed in out_edges)
            ):
                G.nodes[n]["pre_exec_only"] = True

    # 4. Add temporal edges between consecutive events from the same PID
    #    within the time window.
    pid_events: Dict[str, List[Dict[str, Any]]] = {}
    for evt in events:
        pid_events.setdefault(evt["pid"], []).append(evt)

    temporal_edge_count = 0
    for pid, pevents in pid_events.items():
        # Sort by sequence_id for correct temporal order
        pevents_sorted = sorted(pevents, key=lambda e: e.get("sequence_id", 0))
        for i in range(len(pevents_sorted) - 1):
            e_a = pevents_sorted[i]
            e_b = pevents_sorted[i + 1]
            if e_a.get("phase") == "pre_exec" or e_b.get("phase") == "pre_exec":
                continue
            time_a = e_a.get("relative_ms", 0.0)
            time_b = e_b.get("relative_ms", 0.0)
            delta = time_b - time_a
            if delta > 0 and delta <= _TEMPORAL_WINDOW_MS:
                node_a_id = f"{e_a['type']}_{e_a['pid']}_{e_a['target'][:40]}"
                node_b_id = f"{e_b['type']}_{e_b['pid']}_{e_b['target'][:40]}"
                if node_a_id in G and node_b_id in G:
                    G.add_edge(
                        node_a_id,
                        node_b_id,
                        label="temporal",
                        severity=0.0,
                        temporal=True,
                        time_delta_ms=round(delta, 2),
                        signature_tags=[],
                    )
                    temporal_edge_count += 1

    # Calculate centrality measures
    try:
        # Simple betweenness identifies "bridge" nodes.
        betweenness = nx.betweenness_centrality(G)
        degree = nx.degree_centrality(G)
    except Exception:
        betweenness = {}
        degree = {}

    # Convert to Cytoscape format
    cyto_nodes = [
        {
            "data": {
                "id": str(n),
                "label": d.get("label", n),
                "type": d.get("type", "unknown"),
                "severity": d.get("severity", 0.0),
                "signature_tags": d.get("signature_tags", []),
                "betweenness_centrality": round(betweenness.get(n, 0.0), 4),
                "degree_centrality": round(degree.get(n, 0.0), 4),
                **({"phase": d["phase"]} if "phase" in d else {}),
            }
        }
        for n, d in G.nodes(data=True)
    ]
    cyto_edges = [
        {
            "data": {
                "source": str(u),
                "target": str(v),
                "label": d.get("label", ""),
                "severity": d.get("severity", 0.0),
                "signature_tags": d.get("signature_tags", []),
                "temporal": d.get("temporal", False),
                "time_delta_ms": d.get("time_delta_ms", 0.0),
                **({"phase": d["phase"]} if "phase" in d else {}),
            }
        }
        for u, v, d in G.edges(data=True)
    ]

    # Graph stats — extended with severity, destination, signature, and temporal info.
    # Exclude pre_exec runtime-init nodes and edges from workload ML stats & severity.
    workload_nodes = [
        (n, d) for n, d in G.nodes(data=True)
        if d.get("type") != "runtime_init" and not d.get("pre_exec_only", False)
    ]
    net_nodes = [
        d for _, d in workload_nodes
        if d.get("type") == "network"
    ]
    external_net_nodes = [
        d for d in net_nodes
        if d.get("destination_category") not in ("unix", "loopback", "safe_registry")
    ]
    file_nodes = [
        d for _, d in workload_nodes
        if d.get("type") == "file"
    ]
    non_pre_exec_edges = [
        (u, v, d) for u, v, d in G.edges(data=True)
        if d.get("phase") != "pre_exec"
    ]

    graph_stats = {
        "node_count": len(workload_nodes),
        "edge_count": len(non_pre_exec_edges),
        "runtime_init_node_count": G.number_of_nodes() - len(workload_nodes),
        "runtime_init_edge_count": G.number_of_edges() - len(non_pre_exec_edges),
        "network_conn_count": len(net_nodes),
        "external_network_conn_count": len(external_net_nodes),
        "file_read_count": len(file_nodes),
        "total_severity": round(
            sum(d.get("severity", 0.0) for _, _, d in non_pre_exec_edges), 2
        ),
        "max_severity": round(
            max(
                (d.get("severity", 0.0) for _, _, d in non_pre_exec_edges), default=0.0
            ),
            2,
        ),
        "suspicious_network_count": sum(
            1 for d in net_nodes if d.get("destination_category") == "suspicious"
        ),
        "sensitive_file_count": sum(
            1 for d in file_nodes if d.get("severity", 0) >= 8.0
        ),
        "signature_match_count": len(signature_matches) if signature_matches else 0,
        "temporal_edge_count": temporal_edge_count,
        "avg_betweenness": round(
            sum(betweenness.values()) / len(betweenness) if betweenness else 0.0, 4
        ),
        "max_degree": round(max(degree.values(), default=0.0), 4),
    }

    return {
        "nodes": cyto_nodes,
        "edges": cyto_edges,
        "stats": graph_stats,
        "raw_graph": G,
    }
