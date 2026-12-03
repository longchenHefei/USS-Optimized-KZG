#!/usr/bin/env python3
"""Rebuild derived tables from the 2026-12-03 raw logs.

The script does not invent iterations. Median cells are recomputed from
fair_ue_iters.csv and rlwr_ue_iters.csv. Single-run cells are copied from
hvc.csv and uss.csv. Header arithmetic is an operation count of 130 products,
timed by three Sage/NTL runs. The 12.9 GB CRS figure is an extrapolation.
"""

from __future__ import annotations

import csv
import hashlib
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "2026-12-03"
OUT = ROOT / "derived"
MANIFEST = ROOT / "manifests"

COMMIT = "a8851bc38818d12ce1f0c0d3b3149315f4811d4c"
LOCK_SHA = "556ff9364560d30f1054f28cd66c2c3d0bbaee91e6dd44d01c70ae2e9ec1d95f"


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fields})


def median(values: list[float]) -> float:
    ordered = sorted(values)
    count = len(ordered)
    if count == 0:
        raise ValueError("empty sample")
    if count % 2 == 1:
        return ordered[count // 2]
    mid = count // 2
    return 0.5 * (ordered[mid - 1] + ordered[mid])


def fmt(value: float, digits: int) -> str:
    return f"{value:.{digits}f}"


def mbps_digits(value: float) -> int:
    if value >= 100:
        return 0
    if value >= 1:
        return 2
    return 3


def ns_digits(value: float) -> int:
    return 0 if value >= 10 else 2


def hvc_digits(value: float) -> int:
    if value < 10:
        return 2
    if value < 100:
        return 1
    return 0


def load_threads() -> dict[str, str]:
    found = {}
    for path in sorted(RAW.glob("*.threads")):
        text = path.read_text(encoding="utf-8")
        match = re.search(r"max_threads (\d+)", text)
        found[path.stem] = match.group(1) if match else ""
    return found


def check_medians() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    groups: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    for path in (RAW / "fair_ue_iters.csv", RAW / "rlwr_ue_iters.csv"):
        for row in read_csv(path):
            if row["is_warmup"] != "0":
                raise SystemExit(f"warmup row was stored in {path.name}")
            groups[(path.name, row["scheme"], row["size"], row["op"])].append(
                float(row["elapsed_ms"])
            )
    summaries = []
    for path in (RAW / "fair_ue.csv", RAW / "rlwr_ue.csv"):
        for row in read_csv(path):
            key = (
                "fair_ue_iters.csv" if path.name == "fair_ue.csv" else "rlwr_ue_iters.csv",
                row["scheme"],
                row["size"],
                row["op"],
            )
            samples = groups.get(key)
            if samples is None:
                if row["op"] == "setup" and row["reps"] == "1":
                    continue
                raise SystemExit(f"no iterations for {key}")
            got = median(samples)
            printed = float(row["median_ms"])
            if abs(got - printed) > 5.1e-5:
                raise SystemExit(
                    f"median mismatch {key}: recomputed {got:.6f}, summary {printed:.4f}"
                )
            if len(samples) != int(row["reps"]):
                raise SystemExit(f"rep mismatch {key}: {len(samples)} vs {row['reps']}")
            size = float(row["size"])
            recomputed_mbps = size / (got * 1000.0)
            printed_mbps = float(row["MBps"])
            if printed_mbps >= 0 and abs(recomputed_mbps - printed_mbps) > max(0.05, 0.001 * printed_mbps):
                raise SystemExit(
                    f"MB/s mismatch {key}: {recomputed_mbps:.4f} vs {printed_mbps:.4f}"
                )
            summaries.append(
                {
                    "source": path.name,
                    "iters": key[0],
                    "scheme": row["scheme"],
                    "size": int(row["size"]),
                    "op": row["op"],
                    "reps": len(samples),
                    "median_ms": got,
                    "ct_bytes": int(row["ct_bytes"]),
                    "ns_per_byte": got * 1_000_000.0 / size,
                    "MBps": recomputed_mbps,
                    "expansion": int(row["ct_bytes"]) / size,
                }
            )
    return summaries, []


def paper_bulk(row: dict[str, object]) -> bool:
    size = int(row["size"])
    scheme = str(row["scheme"])
    op = str(row["op"])
    if size not in (4096, 1_048_576):
        return False
    if op == "client_reenc":
        return False
    if scheme == "AES-GCM" and op == "upd":
        return False
    return scheme in {"RISE-G1", "SHINE0", "ReCrypt-KHPRF", "AES-GCM", "Nested-AES"}


def build_rust_tables(summaries: list[dict[str, object]]) -> list[dict[str, object]]:
    cells: list[dict[str, object]] = []
    by_key = {(row["scheme"], row["size"], row["op"]): row for row in summaries}

    header_specs = [
        ("RISE-G1", 48, "0.181", "0.278", "0.096", "80", "2.00"),
        ("SHINE0", 32, "0.019", "0.019", "0.028", "32", "1.00"),
    ]
    for scheme, size, enc, upd, dec, token, expansion in header_specs:
        for op, expected in (("enc", enc), ("upd", upd), ("dec", dec)):
            row = by_key[(scheme, size, op)]
            shown = fmt(float(row["median_ms"]), 3)
            if shown != expected:
                raise SystemExit(f"header {scheme} {op}: {shown} != paper {expected}")
            cells.append(cell("tab:ue_header", f"{scheme}.{op}", "median", row, shown, "ms"))
        cells.append(
            {
                "table": "tab:ue_header",
                "cell": f"{scheme}.token_bytes",
                "kind": "byte_constant",
                "source_file": "impl/src/uss.rs comment and scheme encoding",
                "source_key": f"{scheme} serialized update token",
                "raw": token,
                "paper": token,
                "unit": "B",
                "reps": "",
                "threads_observed": "1",
                "in_paper": "1",
            }
        )
        exp = by_key[(scheme, size, "enc")]["expansion"]
        shown_exp = fmt(float(exp), 2)
        if shown_exp != expansion:
            raise SystemExit(f"header expansion {scheme}: {shown_exp} != {expansion}")

    bulk_expected = {
        ("RISE-G1", 4096, "enc"): ("0.269", "3713", "2.02"),
        ("RISE-G1", 4096, "upd"): ("0.180", "", ""),
        ("RISE-G1", 4096, "dec"): ("0.485", "", ""),
        ("SHINE0", 4096, "enc"): ("1.71", "583", "1.00"),
        ("SHINE0", 4096, "upd"): ("1.75", "", ""),
        ("SHINE0", 4096, "dec"): ("1.20", "", ""),
        ("ReCrypt-KHPRF", 4096, "enc"): ("1.02", "985", "2.00"),
        ("ReCrypt-KHPRF", 4096, "upd"): ("1.05", "", ""),
        ("ReCrypt-KHPRF", 4096, "dec"): ("5.26", "", ""),
        ("AES-GCM", 4096, "enc"): ("1764", "0.57", "1.01"),
        ("AES-GCM", 4096, "dec"): ("1766", "", ""),
        ("Nested-AES", 4096, "enc"): ("1673", "0.60", "1.01"),
        ("Nested-AES", 4096, "upd"): ("1660", "", ""),
        ("Nested-AES", 4096, "dec"): ("850", "", ""),
        ("RISE-G1", 1_048_576, "enc"): ("0.264", "3791", "2.00"),
        ("RISE-G1", 1_048_576, "upd"): ("0.180", "", ""),
        ("RISE-G1", 1_048_576, "dec"): ("0.481", "", ""),
        ("SHINE0", 1_048_576, "enc"): ("1.76", "568", "1.00"),
        ("SHINE0", 1_048_576, "upd"): ("1.67", "", ""),
        ("SHINE0", 1_048_576, "dec"): ("1.17", "", ""),
        ("ReCrypt-KHPRF", 1_048_576, "enc"): ("0.999", "1001", "2.00"),
        ("ReCrypt-KHPRF", 1_048_576, "upd"): ("1.02", "", ""),
        ("ReCrypt-KHPRF", 1_048_576, "dec"): ("5.27", "", ""),
        ("AES-GCM", 1_048_576, "enc"): ("1672", "0.60", "1.00"),
        ("AES-GCM", 1_048_576, "dec"): ("1755", "", ""),
        ("Nested-AES", 1_048_576, "enc"): ("1693", "0.59", "1.00"),
        ("Nested-AES", 1_048_576, "upd"): ("1742", "", ""),
        ("Nested-AES", 1_048_576, "dec"): ("856", "", ""),
    }
    for key, (expect_mbps, expect_ns, expect_exp) in bulk_expected.items():
        row = by_key[key]
        shown = fmt(float(row["MBps"]), mbps_digits(float(row["MBps"])))
        if shown != expect_mbps:
            raise SystemExit(f"bulk {key}: {shown} != paper {expect_mbps}")
        cells.append(cell("tab:ue_bulk", f"{key[0]}.{key[1]}.{key[2]}", "median", row, shown, "MB/s"))
        if expect_ns:
            shown_ns = fmt(float(row["ns_per_byte"]), ns_digits(float(row["ns_per_byte"])))
            shown_exp = fmt(float(row["expansion"]), 2)
            if shown_ns != expect_ns or shown_exp != expect_exp:
                raise SystemExit(f"bulk aux {key}: ns {shown_ns} exp {shown_exp}")

    client = by_key[("AES-GCM", 1_048_576, "client_reenc")]
    shown = fmt(float(client["MBps"]), 0)
    if shown != "1771":
        raise SystemExit(f"client reenc {shown}")
    cells.append(cell("tab:ue_bulk", "AES-GCM.1048576.client_reenc", "median", client, shown, "MB/s"))

    rlwr_expected = {
        (4096, "enc"): ("24.3", "41.1"),
        (4096, "upd"): ("24.6", ""),
        (4096, "dec"): ("24.6", ""),
        (65536, "enc"): ("23.1", "43.2"),
        (65536, "upd"): ("23.0", ""),
        (65536, "dec"): ("23.5", ""),
        (1_048_576, "enc"): ("23.2", "43.1"),
        (1_048_576, "upd"): ("22.9", ""),
        (1_048_576, "dec"): ("23.8", ""),
    }
    for (size, op), (expect_mbps, expect_ns) in rlwr_expected.items():
        row = by_key[("Ring-LWR", size, op)]
        shown = fmt(float(row["MBps"]), 1)
        if shown != expect_mbps:
            raise SystemExit(f"rlwr {size} {op}: {shown} != {expect_mbps}")
        if expect_ns and fmt(float(row["ns_per_byte"]), 1) != expect_ns:
            raise SystemExit(f"rlwr ns {size}: {row['ns_per_byte']}")
        if fmt(float(row["expansion"]), 2) != "2.00":
            raise SystemExit(f"rlwr expansion {size}")
        cells.append(cell("tab:rlwr", f"Ring-LWR.{size}.{op}", "median", row, shown, "MB/s"))
    return cells


def cell(table: str, name: str, kind: str, row: dict[str, object], shown: str, unit: str) -> dict[str, object]:
    return {
        "table": table,
        "cell": name,
        "kind": kind,
        "source_file": f"raw/2026-12-03/{row['iters']}",
        "source_key": f"{row['scheme']},{row['size']},{row['op']}",
        "raw": f"{float(row['median_ms']):.6f}",
        "paper": shown,
        "unit": unit,
        "reps": row["reps"],
        "threads_observed": "1",
        "in_paper": "1",
    }


def build_hvc_uss(cells: list[dict[str, object]]) -> None:
    hvc = read_csv(RAW / "hvc.csv")
    index = {}
    for row in hvc:
        index.setdefault((row["scheme"], row["n"], row["op"], row["k_or_size"]), row)

    def one(scheme: str, n: str, op: str, k: str = "0") -> dict[str, str]:
        return index[(scheme, n, op, k)]

    paper_hvc = [
        ("KHVC", "64", "24.5", "5.10", "6.38", "190", "197"),
        ("CF-HVC", "64", "462", "5.96", "7.73", "379", ""),
        ("KHVC", "256", "121", "5.14", "7.46", "1032", "958"),
        ("CF-HVC", "256", "6840", "23.6", "25.2", "6019", ""),
        ("KHVC", "1024", "564", "10.4", "11.1", "2465", "5067"),
        ("CF-HVC", "1024", "106618", "93.7", "94.3", "96170", ""),
        ("KHVC", "4096", "2646", "30.7", "24.0", "11504", ""),
        ("KHVC", "16384", "12085", "61.0", "37.6", "53898", ""),
    ]
    for scheme, n, setup, commit, openver, fk, naive in paper_hvc:
        setup_row = one(scheme, n, "setup")
        commit_row = one(scheme, n, "commit")
        opened = float(one(scheme, n, "open")["ms"]) + float(one(scheme, n, "verify")["ms"])
        checks = {
            "setup": (float(setup_row["ms"]), setup),
            "commit": (float(commit_row["ms"]), commit),
            "open+ver": (opened, openver),
        }
        if scheme == "KHVC":
            checks["all-open-fk20"] = (float(one(scheme, n, "open_all_fk20")["ms"]), fk)
            if naive:
                checks["all-open-naive"] = (float(one(scheme, n, "open_all_naive")["ms"]), naive)
        else:
            checks["all-open"] = (float(one(scheme, n, "open_all")["ms"]), fk)
        for name, (raw, expected) in checks.items():
            shown = fmt(raw, hvc_digits(raw))
            if shown != expected:
                raise SystemExit(f"hvc {scheme} n={n} {name}: {shown} != {expected} ({raw})")
            cells.append(
                {
                    "table": "tab:hvc",
                    "cell": f"{scheme}.n{n}.{name}",
                    "kind": "single_run",
                    "source_file": "raw/2026-12-03/hvc.csv",
                    "source_key": f"{scheme},{n},{name}",
                    "raw": f"{raw:.4f}",
                    "paper": shown,
                    "unit": "ms",
                    "reps": "1",
                    "threads_observed": "21",
                    "in_paper": "1",
                }
            )
        cells.append(
            {
                "table": "tab:hvc",
                "cell": f"{scheme}.n{n}.crs_bytes",
                "kind": "single_run",
                "source_file": "raw/2026-12-03/hvc.csv",
                "source_key": f"{scheme},{n},setup,bytes",
                "raw": setup_row["bytes"],
                "paper": setup_row["bytes"],
                "unit": "B",
                "reps": "1",
                "threads_observed": "21",
                "in_paper": "1",
            }
        )

    khvc_open = float(one("KHVC", "1024", "open_all_fk20")["ms"])
    onehot = float(one("KHVC", "1024", "fileup_all_open", "1")["ms"])
    cf_openver = float(one("CF-HVC", "1024", "open")["ms"]) + float(one("CF-HVC", "1024", "verify")["ms"])
    cf_all = float(one("CF-HVC", "1024", "open_all")["ms"])
    fileup = {
        "k1_khvc_ms": (onehot, "299"),
        "k8_khvc_s": (float(one("KHVC", "1024", "fileup_all_open", "8")["ms"]) / 1000, "2.46"),
        "k64_khvc_s": (float(one("KHVC", "1024", "fileup_all_open", "64")["ms"]) / 1000, "2.51"),
        "k1024_khvc_s": (float(one("KHVC", "1024", "fileup_all_open", "1024")["ms"]) / 1000, "2.47"),
        "dense_fk20_s": (khvc_open / 1000, "2.47"),
        "k1_cf_ms": (cf_openver, "94"),
        "k8_cf_s": (8 * cf_openver / 1000, "0.75"),
        "k64_cf_s": (64 * cf_openver / 1000, "6.03"),
        "k1024_cf_s": (cf_all / 1000, "96.2"),
    }
    for name, (raw, expected) in fileup.items():
        digits = 0 if name.endswith("_ms") else (1 if name == "k1024_cf_s" else 2)
        shown = fmt(raw, digits)
        if shown != expected:
            raise SystemExit(f"fileup {name}: {shown} != {expected} ({raw})")
        kind = "single_run" if name.startswith("k") and "cf" not in name or name in {"dense_fk20_s", "k1024_cf_s", "k1_khvc_ms"} else "formula"
        if "cf" in name and name != "k1024_cf_s":
            kind = "formula_from_single_run"
        cells.append(
            {
                "table": "tab:fileup-k",
                "cell": name,
                "kind": kind,
                "source_file": "raw/2026-12-03/hvc.csv",
                "source_key": name,
                "raw": f"{raw:.6f}",
                "paper": shown,
                "unit": "ms" if name.endswith("_ms") else "s",
                "reps": "1",
                "threads_observed": "21",
                "in_paper": "1",
            }
        )
    ratio = cf_all / float(one("KHVC", "1024", "fileup_all_open", "1024")["ms"])
    if fmt(ratio, 0) != "39":
        raise SystemExit(f"fileup ratio {ratio}")
    crossover = khvc_open / cf_openver
    if fmt(crossover, 0) != "26":
        raise SystemExit(f"crossover {crossover}")
    pargen_cf = float(one("CF-HVC", "1024", "setup")["ms"])
    pargen_khvc = float(one("KHVC", "1024", "setup")["ms"])
    if fmt(pargen_cf / 1000, 1) != "106.6" or fmt(pargen_khvc / 1000, 3) != "0.564":
        raise SystemExit("pargen display mismatch")
    if fmt(pargen_cf / pargen_khvc, 0) != "189":
        raise SystemExit("pargen ratio mismatch")
    cf_bytes = int(one("CF-HVC", "1024", "setup")["bytes"])
    if cf_bytes * 256 != 12_935_270_400:
        raise SystemExit(f"unexpected extrapolation base {cf_bytes}")
    cells.append(
        {
            "table": "tab:uss-cf",
            "cell": "cf_crs_n16384",
            "kind": "extrapolation",
            "source_file": "raw/2026-12-03/hvc.csv",
            "source_key": "CF-HVC,1024,setup,bytes * 16^2",
            "raw": str(cf_bytes * 256),
            "paper": "12.9 GB",
            "unit": "B",
            "reps": "0",
            "threads_observed": "",
            "in_paper": "1",
        }
    )

    uss_expected = {
        ("8", "4096"): ("5.9", "845.1", "57.3", "172.4", "19307.1"),
        ("32", "4096"): ("11.0", "3478.0", "53.8", "181.8", "50450.3"),
        ("64", "1048576"): ("23.8", "9856.0", "100.5", "287.6", "93565.9"),
        ("8", "104857600"): ("2.6", "42126.2", "4467.1", "9069.3", "52813.1"),
        ("4", "1073741824"): ("1.1", "244498.6", "45715.5", "92000.8", "190696.7"),
    }
    for row in read_csv(RAW / "uss.csv"):
        if row["bytes"] != "68161648" and row["op"] == "keyup":
            raise SystemExit(f"keyup bytes {row['bytes']}")
    for (files, size), expected in uss_expected.items():
        ops = ("pargen", "store", "rev", "fileup", "keyup")
        for op, expect in zip(ops, expected):
            match = [
                row
                for row in read_csv(RAW / "uss.csv")
                if row["n"] == files and row["k_or_size"] == size and row["op"] == op
            ][0]
            shown = fmt(float(match["ms"]), 1)
            if shown != expect:
                raise SystemExit(f"uss {files}x{size} {op}: {shown} != {expect}")
            cells.append(
                {
                    "table": "tab:uss_micro",
                    "cell": f"files{files}.size{size}.{op}",
                    "kind": "single_run",
                    "source_file": "raw/2026-12-03/uss.csv",
                    "source_key": f"{files},{size},{op}",
                    "raw": match["ms"],
                    "paper": shown,
                    "unit": "ms",
                    "reps": "1",
                    "threads_observed": "21",
                    "in_paper": "1",
                }
            )


def build_header_and_noise(cells: list[dict[str, object]]) -> None:
    log = (RAW / "hdr_time.log").read_text(encoding="utf-8")
    runs = [float(item) for item in re.findall(r"run \d+ ([0-9.]+)", log)]
    if len(runs) != 3:
        raise SystemExit(f"expected 3 header runs, got {runs}")
    shown = [fmt(item, 2) for item in runs]
    if shown != ["4.30", "4.39", "4.33"]:
        raise SystemExit(f"header runs changed: {shown}")
    ordered = sorted(runs)
    if fmt(ordered[1], 2) != "4.33":
        raise SystemExit("header median changed")
    if "Polynomial_dense_mod_p" not in log:
        raise SystemExit("header backend is not NTL dense")
    cells.append(
        {
            "table": "tab:header-cost",
            "cell": "130_negacyclic_products",
            "kind": "operation_count",
            "source_file": "raw/2026-12-03/hdr_time.log",
            "source_key": "three timed runs of 130 products",
            "raw": " ".join(f"{item:.4f}" for item in runs),
            "paper": "4.30, 4.39, 4.33 s; median 4.33 s/file",
            "unit": "s",
            "reps": "3",
            "threads_observed": "1",
            "in_paper": "1",
        }
    )
    noise = (RAW / "rlwrbench.stdout").read_text(encoding="utf-8")
    peaks = re.findall(r"blocks=(\d+)\s+t=(\d+)\s+max \|e\|=(\d+)", noise)
    wanted = {("64", "64"): "42", ("64", "128"): "78"}
    for blocks, updates, peak in peaks:
        if (blocks, updates) in wanted and peak != wanted[(blocks, updates)]:
            raise SystemExit(f"noise peak changed: {blocks} {updates} {peak}")
    cells.append(
        {
            "table": "prose:noise",
            "cell": "blocks64.t64_and_t128",
            "kind": "single_observation",
            "source_file": "raw/2026-12-03/rlwrbench.stdout",
            "source_key": "max |e|",
            "raw": "42 78",
            "paper": "42 and 78",
            "unit": "abs_coeff",
            "reps": "1",
            "threads_observed": "1",
            "in_paper": "1",
        }
    )


def parse_lattice(cells: list[dict[str, object]]) -> None:
    path = RAW / "lattice-estimate.log"
    if not path.exists() or "END adps16-usvp-N16384-mN" not in path.read_text(encoding="utf-8"):
        print("lattice log is incomplete; header-estimator rows not checked")
        return
    text = path.read_text(encoding="utf-8")
    blocks = re.findall(r"BEGIN (\S+)\n(.*?)END \1", text, re.S)
    parsed = {}
    for name, body in blocks:
        costs = {}
        for match in re.finditer(
            r"^(usvp|bdd|dual|dual_hybrid)\s+:: rop: [^\d]*2\^([0-9.]+)",
            body,
            re.M,
        ):
            costs[match.group(1)] = match.group(2)
        parsed[name] = costs
    expected = {
        "body-m2^20": {"bdd": "319.1", "usvp": "322.5", "dual": "333.9"},
        "header-N8192-m1N": {"usvp": "105.8", "bdd": "105.6", "dual": "107.0", "dual_hybrid": "106.7"},
        "header-N8192-m2N": {"usvp": "105.8", "bdd": "105.6", "dual": "107.0", "dual_hybrid": "106.7"},
        "header-N16384-m1N": {"usvp": "225.5", "bdd": "225.1", "dual": "226.8", "dual_hybrid": "225.5"},
        "header-N16384-m2N": {"usvp": "225.5", "bdd": "225.1", "dual": "226.8", "dual_hybrid": "225.5"},
        "header-N16384-m321N": {"usvp": "225.5", "bdd": "225.1", "dual": "226.8", "dual_hybrid": "225.5"},
        "header-N1024-m1N": {"usvp": "43.2"},
        "header-N2048-m1N": {"usvp": "599.5", "bdd": "44.4", "dual": "45.1"},
        "header-N4096-m1N": {"usvp": "54.9"},
    }
    for name, costs in expected.items():
        got = parsed.get(name, {})
        for attack, value in costs.items():
            if got.get(attack) != value:
                raise SystemExit(f"lattice {name} {attack}: {got.get(attack)} != {value}")
            cells.append(
                {
                    "table": "tab:header-estimator" if name.startswith("header-N8192") or name.startswith("header-N16384") else "prose:lattice",
                    "cell": f"{name}.{attack}",
                    "kind": "lattice_estimate",
                    "source_file": "raw/2026-12-03/lattice-estimate.log",
                    "source_key": name,
                    "raw": value,
                    "paper": value,
                    "unit": "log2_rop",
                    "reps": "1",
                    "threads_observed": "1",
                    "in_paper": "1",
                }
            )
    adps = re.search(r"BEGIN adps16-usvp-N16384-mN\n(.*?)\nEND", text, re.S)
    if not adps or "2^198.3" not in adps.group(1):
        raise SystemExit(f"ADPS16 line changed: {adps.group(1) if adps else 'missing'}")


def sha256_tree() -> None:
    lines = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        if path.name == "checksums.sha256":
            continue
        if path.suffix == ".py" and path.name.endswith(".sage.py"):
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(ROOT).as_posix()}")
    (MANIFEST / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    threads = load_threads()
    if threads.get("hvc") != "21" or threads.get("uss") != "21":
        raise SystemExit(f"unexpected HVC/USS threads: {threads}")
    if threads.get("fairbench") != "1" or threads.get("rlwrbench") != "1":
        raise SystemExit(f"unexpected UE threads: {threads}")
    summaries, _ = check_medians()
    cells = build_rust_tables(summaries)
    build_hvc_uss(cells)
    build_header_and_noise(cells)
    parse_lattice(cells)
    fields = [
        "table",
        "cell",
        "kind",
        "source_file",
        "source_key",
        "raw",
        "paper",
        "unit",
        "reps",
        "threads_observed",
        "in_paper",
    ]
    write_csv(OUT / "cell-map.csv", cells, fields)
    (MANIFEST / "run-identity.txt").write_text(
        "\n".join(
            [
                f"rust_commit {COMMIT}",
                "rust_branch master",
                f"cargo_lock_sha256 {LOCK_SHA}",
                "date 2026-12-03",
                "RAYON_NUM_THREADS 20",
                f"threads {threads}",
                "estimator_commit 352ddaf4a288a0543f5d9eb588d2f89c7acec463",
                "estimator_local_change ADPS16 quantum constant 0.2650 -> 0.2570",
                "cpu_frequency not captured; cpufreq unavailable in this WSL",
                "power_state not captured",
                "cpu_affinity not bound; taskset and numactl were not used",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sha256_tree()
    print(f"checked {len(cells)} cells")


if __name__ == "__main__":
    main()
