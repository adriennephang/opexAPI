"""
ADO Ticket Counter — main entry point.

Usage
-----
    python main.py [options]

Options
-------
    --format  {table|json|csv}   Output format  (default: table)
    --by-type                    Also break down counts by work-item type
    --output  FILE               Write results to FILE instead of stdout
    --boards                     List available boards and exit
    --auth-check                 Validate auth mode and ADO connectivity, then exit
    -v / --verbose               Enable debug logging
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import sys
from collections import defaultdict
from typing import Any

from ado_client import ADOClient


# ── Logging ───────────────────────────────────────────────────────────────────

def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        level=level,
    )


# ── Aggregation ───────────────────────────────────────────────────────────────

def count_by_state(
    items: list[dict[str, Any]]
) -> dict[str, int]:
    """Return {state: count} mapping sorted by descending count."""
    counts: dict[str, int] = defaultdict(int)
    for item in items:
        counts[item["state"]] += 1
    return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True))


def count_by_state_and_type(
    items: list[dict[str, Any]]
) -> dict[str, dict[str, int]]:
    """Return {state: {work_item_type: count}} nested mapping."""
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for item in items:
        counts[item["state"]][item["work_item_type"]] += 1
    # Convert to plain dicts, sorted by total desc
    state_totals = {
        state: sum(type_counts.values())
        for state, type_counts in counts.items()
    }
    return {
        state: dict(
            sorted(type_counts.items(), key=lambda kv: kv[1], reverse=True)
        )
        for state, type_counts in sorted(
            counts.items(),
            key=lambda kv: state_totals[kv[0]],
            reverse=True,
        )
    }


# ── Formatters ────────────────────────────────────────────────────────────────

def _max_len(values: list[str], header: str) -> int:
    return max(len(header), *(len(v) for v in values) if values else [0])


def format_table(
    state_counts: dict[str, int],
    by_type: dict[str, dict[str, int]] | None,
) -> str:
    buf = io.StringIO()
    total = sum(state_counts.values())

    if by_type is None:
        # ── Simple table ────────────────────────────────────────────────────
        states = list(state_counts.keys())
        counts = [str(state_counts[s]) for s in states]
        pcts = [f"{state_counts[s] / total * 100:.1f}%" if total else "0%" for s in states]

        w_state = _max_len(states, "State")
        w_count = _max_len(counts, "Count")
        w_pct   = _max_len(pcts,   "% of Total")

        sep = f"+{'-' * (w_state + 2)}+{'-' * (w_count + 2)}+{'-' * (w_pct + 2)}+"
        row = f"| {{:<{w_state}}} | {{:>{w_count}}} | {{:>{w_pct}}} |"

        buf.write(sep + "\n")
        buf.write(row.format("State", "Count", "% of Total") + "\n")
        buf.write(sep + "\n")
        for s, c, p in zip(states, counts, pcts):
            buf.write(row.format(s, c, p) + "\n")
        buf.write(sep + "\n")
        buf.write(row.format("TOTAL", str(total), "100.0%") + "\n")
        buf.write(sep + "\n")
    else:
        # ── Detailed table with type breakdown ─────────────────────────────
        all_types: list[str] = []
        for type_counts in by_type.values():
            for t in type_counts:
                if t not in all_types:
                    all_types.append(t)

        col_w = [max(len(t), 5) for t in all_types]
        w_state = max(len("State"), *(len(s) for s in by_type))
        w_total = max(len("Total"), *(len(str(sum(tc.values()))) for tc in by_type.values()))

        header_row = (
            "| " + f"{'State':<{w_state}}" + " | "
            + " | ".join(f"{t:^{col_w[i]}}" for i, t in enumerate(all_types))
            + " | " + f"{'Total':>{w_total}}" + " |"
        )
        sep_parts = (
            ["-" * (w_state + 2)]
            + ["-" * (col_w[i] + 2) for i in range(len(all_types))]
            + ["-" * (w_total + 2)]
        )
        sep = "+" + "+".join(sep_parts) + "+"

        buf.write(sep + "\n")
        buf.write(header_row + "\n")
        buf.write(sep + "\n")

        grand_by_type: dict[str, int] = defaultdict(int)
        for state, type_counts in by_type.items():
            row_total = sum(type_counts.values())
            cells = [
                str(type_counts.get(t, 0)) for t in all_types
            ]
            row = (
                "| " + f"{state:<{w_state}}" + " | "
                + " | ".join(f"{cells[i]:>{col_w[i]}}" for i in range(len(all_types)))
                + " | " + f"{row_total:>{w_total}}" + " |"
            )
            buf.write(row + "\n")
            for t, c in type_counts.items():
                grand_by_type[t] += c

        buf.write(sep + "\n")
        grand_cells = [str(grand_by_type.get(t, 0)) for t in all_types]
        grand_row = (
            "| " + f"{'TOTAL':<{w_state}}" + " | "
            + " | ".join(f"{grand_cells[i]:>{col_w[i]}}" for i in range(len(all_types)))
            + " | " + f"{total:>{w_total}}" + " |"
        )
        buf.write(grand_row + "\n")
        buf.write(sep + "\n")

    return buf.getvalue()


def format_json(
    state_counts: dict[str, int],
    by_type: dict[str, dict[str, int]] | None,
) -> str:
    payload: dict[str, Any] = {
        "total": sum(state_counts.values()),
        "by_state": state_counts,
    }
    if by_type is not None:
        payload["by_state_and_type"] = by_type
    return json.dumps(payload, indent=2)


def format_csv(
    state_counts: dict[str, int],
    by_type: dict[str, dict[str, int]] | None,
) -> str:
    buf = io.StringIO()
    total = sum(state_counts.values())

    if by_type is None:
        writer = csv.writer(buf)
        writer.writerow(["State", "Count", "% of Total"])
        for state, count in state_counts.items():
            pct = f"{count / total * 100:.1f}" if total else "0"
            writer.writerow([state, count, pct])
        writer.writerow(["TOTAL", total, "100.0"])
    else:
        all_types: list[str] = []
        for tc in by_type.values():
            for t in tc:
                if t not in all_types:
                    all_types.append(t)

        writer = csv.writer(buf)
        writer.writerow(["State"] + all_types + ["Total"])
        for state, type_counts in by_type.items():
            row_total = sum(type_counts.values())
            writer.writerow(
                [state] + [type_counts.get(t, 0) for t in all_types] + [row_total]
            )

    return buf.getvalue()


# ── CLI ───────────────────────────────────────────────────────────────────────

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Count ADO work items grouped by state.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )
    p.add_argument(
        "--by-type",
        action="store_true",
        help="Break down counts by work-item type within each state",
    )
    p.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Write output to FILE (default: stdout)",
    )
    p.add_argument(
        "--boards",
        action="store_true",
        help="List available boards for the configured team and exit",
    )
    p.add_argument(
        "--auth-check",
        action="store_true",
        help="Validate configured authentication and ADO connectivity, then exit",
    )
    p.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    return p


def main() -> None:
    args = build_arg_parser().parse_args()
    _setup_logging(args.verbose)

    client = ADOClient()

    # ── Startup auth/connectivity check mode ────────────────────────────────
    if args.auth_check:
        check = client.run_startup_check()
        print("Startup check passed.")
        print(json.dumps(check, indent=2))
        return

    # ── Board listing mode ───────────────────────────────────────────────────
    if args.boards:
        boards = client.get_boards()
        if not boards:
            print("No boards found (check ADO_ORG, ADO_PROJECT, ADO_TEAM).")
            return
        print(f"\nBoards in '{client._base_url}':\n")
        for b in boards:
            print(f"  [{b.get('id', '?')}]  {b.get('name', '?')}")
        return

    # ── Main reporting mode ──────────────────────────────────────────────────
    logging.getLogger(__name__).info(
        "Fetching work items (org=%s, project=%s) …",
        client._base_url.split("/")[3],
        client._base_url.split("/")[4],
    )

    items = client.get_work_items()

    if not items:
        print("No work items found with the current configuration.")
        return

    state_counts = count_by_state(items)
    by_type = count_by_state_and_type(items) if args.by_type else None

    # ── Format output ────────────────────────────────────────────────────────
    formatters = {
        "table": format_table,
        "json":  format_json,
        "csv":   format_csv,
    }
    output = formatters[args.format](state_counts, by_type)

    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(output)
        print(f"Results written to {args.output}")
    else:
        print(output)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        logging.getLogger(__name__).error("Fatal: %s", exc)
        sys.exit(1)
