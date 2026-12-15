import argparse
import json
import os
import sys
import traceback
from urllib.parse import unquote, urlparse


def build_uri_base_map(run, repo_path):
    """Map uriBaseId values to filesystem roots (SARIF 2.1 originalUriBaseIds)."""
    bases = {entry["id"]: entry["uri"] for entry in run.get("originalUriBaseIds", []) or [] if entry.get("id") and entry.get("uri")}
    # Common producer convention when originalUriBaseIds is omitted.
    bases.setdefault("%SRCROOT%", repo_path)
    return bases


def uri_to_path(uri):
    """Normalize file URIs and platform paths to a local filesystem path."""
    if uri.startswith("file://"):
        parsed = urlparse(uri)
        path = unquote(parsed.path)
        if os.name == "nt" and len(path) >= 3 and path[0] == "/" and path[2] == ":":
            path = path[1:]
        return os.path.normpath(path)
    if os.path.isabs(uri):
        return os.path.normpath(uri)
    return uri


def resolve_artifact_path(artifact_location, uri_bases, repo_path):
    """
    Resolve artifactLocation.uri per SARIF 2.1.

    Relative URIs are resolved against originalUriBaseIds[uriBaseId], falling
    back to --repo when the base id is unknown (e.g. %SRCROOT%).
    """
    uri = artifact_location.get("uri")
    if not uri:
        raise ValueError("artifactLocation.uri is required")

    uri = uri_to_path(uri)
    if os.path.isabs(uri):
        return uri

    base_id = artifact_location.get("uriBaseId")
    if base_id and base_id in uri_bases:
        base = uri_to_path(uri_bases[base_id])
        if not os.path.isabs(base):
            base = os.path.join(repo_path, base)
        return os.path.normpath(os.path.join(base, uri))

    return os.path.normpath(os.path.join(repo_path, uri))


def region_bounds(region):
    """Return 1-based line/column bounds; SARIF region fields are optional."""
    start_line = region.get("startLine", 1)
    end_line = region.get("endLine", start_line)
    start_column = region.get("startColumn", 1)
    end_column = region.get("endColumn", start_column)
    return start_line, start_column, end_line, end_column


def region_snippet(region):
    """Prefer embedded snippet.text when the producer supplies it."""
    snippet = region.get("snippet")
    if isinstance(snippet, dict):
        text = snippet.get("text")
        if text is not None:
            return text
    return None


def read_region_segment(file_path, start_line, start_column, end_line, end_column):
    with open(file_path, encoding="utf-8", errors="ignore") as handle:
        lines = handle.readlines()

    if start_line < 1 or end_line > len(lines):
        raise IndexError(f"region {start_line}:{start_column}-{end_line}:{end_column} outside file")

    if start_line == end_line:
        line = lines[start_line - 1]
        return line[start_column - 1 : end_column]

    parts = []
    for line_no in range(start_line, end_line + 1):
        line = lines[line_no - 1]
        if line_no == start_line:
            parts.append(line[start_column - 1 :])
        elif line_no == end_line:
            parts.append(line[:end_column])
        else:
            parts.append(line)
    return "".join(parts)


def read_extended_segment(file_path, start_line, start_column, end_line, end_column, segment):
    """Expand a region to the enclosing call expression when possible."""
    with open(file_path, encoding="utf-8", errors="ignore") as handle:
        lines = handle.readlines()

    start_line_idx = start_line - 1
    line_num = start_line_idx
    prefix = ""
    while line_num >= 0:
        line = lines[line_num]
        if line_num == start_line_idx:
            prefix = line[: start_column - 1] + prefix
        else:
            prefix = line + prefix
        if "(" in line:
            break
        line_num -= 1

    line_num = start_line_idx
    open_paren_count = prefix.count("(")
    close_paren_count = prefix.count(")")
    extended = prefix + segment

    while line_num < len(lines):
        if line_num == start_line_idx:
            line_part = lines[line_num][end_column - 1 :]
            extended += line_part
            open_paren_count += line_part.count("(")
            close_paren_count += line_part.count(")")
        elif line_num > start_line_idx:
            line = lines[line_num]
            extended += line
            open_paren_count += line.count("(")
            close_paren_count += line.count(")")
        if open_paren_count > 0 and open_paren_count == close_paren_count:
            break
        line_num += 1

    return extended.strip()


class Location:
    """One SARIF code-flow step (threadFlow.locations[].location)."""

    def __init__(self, location, repo_path, uri_bases):
        self.id = location.get("id")
        physical = location.get("physicalLocation") or {}
        artifact = physical.get("artifactLocation") or {}
        region = physical.get("region") or {}

        self.uri = artifact.get("uri", "")
        self.uri_base_id = artifact.get("uriBaseId")
        self.start_line, self.start_column, self.end_line, self.end_column = region_bounds(region)
        self.file_path = resolve_artifact_path(artifact, uri_bases, repo_path)
        self.segment, self.extended_segment = self._load_segments(region)

    def _load_segments(self, region):
        snippet = region_snippet(region)
        if snippet is not None:
            return snippet, snippet

        try:
            segment = read_region_segment(
                self.file_path,
                self.start_line,
                self.start_column,
                self.end_line,
                self.end_column,
            )
            extended = read_extended_segment(
                self.file_path,
                self.start_line,
                self.start_column,
                self.end_line,
                self.end_column,
                segment,
            )
            return segment, extended
        except Exception as exc:
            print(
                f"Warning: could not read snippet from {self.file_path} "
                f"({self.start_line}:{self.start_column}-{self.end_line}:{self.end_column}): {exc}",
                file=sys.stderr,
            )
            return "", ""


def count_results_by_rule_id(sarif_data):
    rule_counts = {}
    for run in sarif_data.get("runs", []):
        for index, result in enumerate(run.get("results", [])):
            rule_id = result.get("ruleId")
            if not rule_id:
                continue
            entry = rule_counts.setdefault(
                rule_id,
                {"count": 0, "flow_count": 0, "indices": [], "code_flows": []},
            )
            entry["count"] += 1
            entry["indices"].append(index)
            if result.get("codeFlows"):
                entry["flow_count"] += 1
                entry["code_flows"].append(result["codeFlows"])
    return dict(sorted(rule_counts.items(), key=lambda item: item[1]["count"], reverse=True))


def get_sarif_local(filename):
    with open(filename, encoding="utf-8") as handle:
        return json.load(handle)


def get_hotspot(rule_counts, repo_path, uri_bases, rule_name=None):
    sources = {}
    propagators = {}
    sinks = {}
    findings_count = 0

    if rule_name not in rule_counts:
        return findings_count, sources, propagators, sinks

    rule_entry = rule_counts[rule_name]
    all_code_flows = rule_entry.get("code_flows", [])
    findings_count = rule_entry.get("flow_count", 0)
    if not all_code_flows:
        return findings_count, sources, propagators, sinks

    for code_flow_list in all_code_flows:
        for code_flow in code_flow_list:
            for thread_flow in code_flow.get("threadFlows", []):
                locations = thread_flow.get("locations", [])
                num_locations = len(locations)
                for index, loc_ref in enumerate(locations):
                    location = loc_ref.get("location")
                    if not location:
                        continue

                    location_object = Location(location, repo_path, uri_bases)
                    instance_details = {
                        "file_path": location_object.file_path,
                        "extended_segment": location_object.extended_segment,
                        "index": index,
                        "locations": num_locations,
                    }

                    if num_locations == 1:
                        category = sinks
                    elif index == 0:
                        category = sources
                    elif index == num_locations - 1:
                        category = sinks
                    else:
                        category = propagators

                    key = location_object.segment or f"<empty@{location_object.file_path}:{location_object.start_line}>"
                    category.setdefault(key, {"count": 0, "instances": []})
                    category[key]["count"] += 1
                    category[key]["instances"].append(instance_details)

    sources = dict(sorted(sources.items(), key=lambda item: item[1]["count"], reverse=True))
    propagators = dict(sorted(propagators.items(), key=lambda item: item[1]["count"], reverse=True))
    sinks = dict(sorted(sinks.items(), key=lambda item: item[1]["count"], reverse=True))
    return findings_count, sources, propagators, sinks


def write_hotspots(handle, rule_counts, repo_path, uri_bases, print_locations, print_extended):
    for rule_id in rule_counts:
        findings_count, sources, propagators, sinks = get_hotspot(
            rule_counts, repo_path, uri_bases, rule_name=rule_id
        )
        if findings_count <= 0:
            continue

        handle.write(f"{rule_id}: {findings_count} findings with code flows\n")

        for label, bucket in (("Sinks", sinks), ("Sources", sources), ("Propagators", propagators)):
            handle.write(f"  {label}:\n")
            if not bucket:
                continue
            for segment, details in bucket.items():
                handle.write(f"    [{details['count']}] {segment.strip()}\n")
                if not (print_locations or print_extended):
                    continue
                for instance_index, instance in enumerate(details["instances"], start=1):
                    handle.write(f"          Instance_{instance_index}: {{\n")
                    if print_locations:
                        handle.write(f"          'file_path': '{instance['file_path']}',\n")
                    if print_extended:
                        escaped = instance["extended_segment"].replace('"', '\\"')
                        handle.write(f'          "extended_segment": "{escaped}",\n')
                        handle.write(f"          'index': {instance['index']},\n")
                        handle.write(f"          'locations': {instance['locations']}\n")
                    handle.write("    }\n")


def main():
    parser = argparse.ArgumentParser(description="Analyze SARIF files to find hotspots.")
    parser.add_argument("--sarif", required=True, help="Path to the SARIF file.")
    parser.add_argument("--repo", required=True, help="Path to the repository root.")
    parser.add_argument("--output", required=True, help="Path to the output file.")
    parser.add_argument("--print-locations", action="store_true", help="Print file paths for each hotspot.")
    parser.add_argument("--print-extended", action="store_true", help="Print the extended segment for each hotspot.")
    args = parser.parse_args()

    repo_path = os.path.abspath(args.repo)
    sarif_json = get_sarif_local(args.sarif)
    runs = sarif_json.get("runs", [])
    if not runs:
        raise SystemExit("SARIF file contains no runs.")

    # Most tools emit a single run; merge rule counts if multiple are present.
    rule_counts = {}
    uri_bases = build_uri_base_map(runs[0], repo_path)
    for run in runs:
        uri_bases.update(build_uri_base_map(run, repo_path))
        for rule_id, entry in count_results_by_rule_id({"runs": [run]}).items():
            merged = rule_counts.setdefault(
                rule_id,
                {"count": 0, "flow_count": 0, "indices": [], "code_flows": []},
            )
            merged["count"] += entry["count"]
            merged["flow_count"] += entry["flow_count"]
            merged["indices"].extend(entry["indices"])
            merged["code_flows"].extend(entry["code_flows"])

    with open(args.output, "w", encoding="utf-8") as handle:
        write_hotspots(handle, rule_counts, repo_path, uri_bases, args.print_locations, args.print_extended)


if __name__ == "__main__":
    main()
