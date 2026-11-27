#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""qalypto-verify: independently verify Qalypto market data exports.

Implements the verifier side of the Qalypto Proof Layer Specification
(PROOF_LAYER_SPEC.md, algo_version 1 to 5). Python standard library only.
algo_version 2 (days from 2026-11-11) adds two cells under the venue
"qalypto": alert_emission and alert_delivery (spec section 9).
algo_version 3 (days from 2026-11-12) adds the on-chain record: the final
blocks of btc, eth and tron, the transfers of eth and tron, the inputs and
outputs of btc, and under "qalypto" chain_attribution and
chain_label_sighting (spec section 10).
algo_version 4 (days from 2026-11-21) adds Lagebild under "qalypto":
lagebild_evidence (every sighting of every evidence, with the hash of the
original bytes), lagebild_event and lagebild_story (spec section 11).
algo_version 5 (days from 2026-11-27) adds trade_completeness under
"qalypto": per exchange and symbol, how many trades the exchange's own
public daily archive holds, how many we hold, how many we took from the
archive and how many are still missing; "not_provable" where no archive
comparison exists (spec section 12).
You do not need to trust or even reach any Qalypto system to run this.

Verify a data export against a published cell root:
    python3 qalypto_verify.py cell --rows export.tsv --root <hex>
    (a qalypto alert cell of a v2 day and lagebild_evidence take each distinct line once: --distinct)

Verify a day's super-root against its registry entry:
    python3 qalypto_verify.py day --registry 2026-07-01-r0.json

Verify the RFC-3161 timestamp (needs openssl and the TSA's CA chain):
    python3 qalypto_verify.py tst --registry 2026-07-01-r0.json --cafile tsa-chain.pem

Verify the Bitcoin anchor (needs the OpenTimestamps client, `pip install
opentimestamps-client`):
    python3 qalypto_verify.py ots --registry 2026-07-01-r0.json

Verify a single-row inclusion proof (from POST /proof/inclusion, or the proof
of an alert delivery from GET /v1/deliveries/{id}/proof of the customer API):
    python3 qalypto_verify.py inclusion --proof proof.json
    python3 qalypto_verify.py inclusion --proof proof.json --registry 2026-07-05-r0.json

Verify a completeness export (algo_version 5) and print the balance per exchange:
    python3 qalypto_verify.py completeness --rows completeness.tsv --registry 2026-11-27-r1.json

Verify raw-archive files against a day's raw cell (wire-to-row chain):
    python3 qalypto_verify.py raw --dir ./raw/binance/2026-07-07 --root <hex>

Exit code 0 = proof valid, 1 = MISMATCH, 2 = usage/input error.
"""

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile

ALGO_VERSIONS = (1, 2, 3, 4, 5)
ALERT_CELLS = ("alert_emission", "alert_delivery")     # venue "qalypto", algo_version 2
CHAIN_CELLS = (("btc", "chain_block"), ("eth", "chain_block"), ("tron", "chain_block"),
               ("btc", "chain_btc_flow"), ("eth", "chain_transfer"), ("tron", "chain_transfer"),
               ("qalypto", "chain_attribution"), ("qalypto", "chain_label_sighting"))   # algo_version 3
EVIDENCE_CELLS = (("qalypto", "lagebild_evidence"), ("qalypto", "lagebild_event"),
                  ("qalypto", "lagebild_story"))                                         # algo_version 4
COMPLETENESS_CELL = ("qalypto", "trade_completeness")                                    # algo_version 5
COMPLETENESS_COLUMNS = ("day", "exchange", "symbol", "method", "status", "check_status", "archive_source",
                        "archive_sha256", "archive_rows", "stored_rows", "backfilled", "missing", "not_in_archive",
                        "checked_at", "note")
EXTRA_VENUES = ("qalypto", "btc", "eth", "tron")       # a chain's raw cell ("btc", "raw") is optional, like a venue's


def extra_cells(algo: int) -> set:
    """the cells a day of this algo_version holds besides the market and raw cells, exactly"""
    out = set()
    if algo >= 2:
        out |= {("qalypto", c) for c in ALERT_CELLS}
    if algo >= 3:
        out |= set(CHAIN_CELLS)
    if algo >= 4:
        out |= set(EVIDENCE_CELLS)
    if algo >= 5:
        out.add(COMPLETENESS_CELL)
    return out


# --- Merkle, exactly as specified (RFC 6962 style) ---------------------------

def leaf_hash(line: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + line).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(sorted_lines) -> bytes:
    """Peak-stack construction; identical result to RFC 6962 MTH."""
    peaks = []
    for line in sorted_lines:
        h, lvl = leaf_hash(line), 0
        while peaks and peaks[-1][0] == lvl:
            _plvl, ph = peaks.pop()
            h, lvl = node_hash(ph, h), lvl + 1
        peaks.append((lvl, h))
    if not peaks:
        return hashlib.sha256(b"").digest()
    h = peaks[-1][1]
    for _lvl, ph in reversed(peaks[:-1]):
        h = node_hash(ph, h)
    return h


def root_of_file(path: str, distinct: bool = False) -> tuple:
    """Canonical lines = raw TSV lines, bytewise-sorted, no trailing newline.
    distinct: each line once (the alert cells of algo_version 2, lagebild_evidence of algo_version 4)."""
    with open(path, "rb") as f:
        lines = [ln.rstrip(b"\r\n") for ln in f if ln.strip()]
    if distinct:
        lines = list(set(lines))
    lines.sort()
    return merkle_root(lines).hex(), len(lines)


# --- subcommands --------------------------------------------------------------

def cmd_cell(args):
    got, n = root_of_file(args.rows, distinct=args.distinct)
    ok = got == args.root.lower()
    print(f"rows: {n}")
    print(f"computed root: {got}")
    print(f"expected root: {args.root.lower()}")
    print("RESULT: VALID" if ok else "RESULT: MISMATCH")
    return 0 if ok else 1


def load_registry(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def cmd_day(args):
    reg = load_registry(args.registry)
    algo = int(reg.get("algo_version", -1))
    if algo not in ALGO_VERSIONS:
        print(f"unsupported algo_version {reg.get('algo_version')}", file=sys.stderr)
        return 2
    extra = {(c["venue"], c["channel"]) for c in reg["cells"]
             if c["venue"] in EXTRA_VENUES and c["channel"] != "raw"}
    want = extra_cells(algo)
    if extra != want:
        missing = ", ".join(sorted(f"{v}/{c}" for v, c in want - extra)) or "none"
        foreign = ", ".join(sorted(f"{v}/{c}" for v, c in extra - want)) or "none"
        print(f"algo_version {algo} cells: MISMATCH (missing [{missing}], not of this version [{foreign}]; "
              f"v1 holds no alert or chain cell, v2 the alert cells, v3 also the chain cells, v4 also Lagebild, v5 also trade_completeness)")
        return 1
    lines = sorted(
        f"{c['venue']}|{c['channel']}|{c['root']}|{c['row_count']}".encode()
        for c in reg["cells"]
    )
    got = merkle_root(lines).hex()
    exp = reg["super_root"].lower()
    print(f"cells: {len(lines)}")
    print(f"computed super-root: {got}")
    print(f"expected super-root: {exp}")
    ok = got == exp
    print("RESULT: VALID" if ok else "RESULT: MISMATCH")
    return 0 if ok else 1


def cmd_tst(args):
    reg = load_registry(args.registry)
    token_b64 = reg.get("tst_token") or ""
    if not token_b64:
        print("registry entry carries no tst_token (has_tst false?)", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        with open(f"{tmp}/t.tsr", "wb") as f:
            f.write(base64.b64decode(token_b64))
        cmd = (f"openssl ts -verify -digest {reg['super_root']} -sha256 "
               f"-in {tmp}/t.tsr -CAfile {args.cafile}")
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        print(r.stdout.strip() or r.stderr.strip())
        return 0 if r.returncode == 0 else 1


def cmd_ots(args):
    reg = load_registry(args.registry)
    proof_b64 = reg.get("ots_proof") or ""
    if not proof_b64:
        print("registry entry carries no ots_proof", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        with open(f"{tmp}/root.bin", "wb") as f:
            f.write(bytes.fromhex(reg["super_root"]))
        with open(f"{tmp}/root.bin.ots", "wb") as f:
            f.write(base64.b64decode(proof_b64))
        r = subprocess.run(f"ots verify {tmp}/root.bin.ots", shell=True,
                           capture_output=True, text=True)
        print(r.stdout.strip() or r.stderr.strip())
        return 0 if r.returncode == 0 else 1


def fold_path(start: bytes, path) -> bytes:
    """Fold a sibling path: each element is {'side': 'L'|'R', 'hash': hex}.
    'L' means the sibling sits LEFT of the running hash."""
    h = start
    for step in path:
        sib = bytes.fromhex(step["hash"])
        h = node_hash(sib, h) if step["side"] == "L" else node_hash(h, sib)
    return h


def cmd_inclusion(args):
    """Verify one row's membership: leaf -> cell root -> super root, all
    offline. With --registry, the super root is also checked against the
    published registry entry (and thus against its TSA/Bitcoin anchors)."""
    with open(args.proof, "r", encoding="utf-8") as f:
        p = json.load(f)
    if int(p.get("algo_version", -1)) not in ALGO_VERSIONS:
        print(f"unsupported algo_version {p.get('algo_version')}", file=sys.stderr)
        return 2

    got_cell = fold_path(leaf_hash(p["leaf_line"].encode()), p["cell_path"]).hex()
    ok_cell = got_cell == p["cell_root"].lower()
    print(f"leaf -> cell root: {got_cell} "
          f"({'ok' if ok_cell else 'MISMATCH vs ' + p['cell_root']})")

    want_leaf = (f"{p['venue']}|{p['channel']}|{p['cell_root']}"
                 f"|{p['cell_row_count']}")
    ok_leaf = p["super_leaf"] == want_leaf
    print(f"super leaf binds cell: {'ok' if ok_leaf else 'MISMATCH'}")

    got_super = fold_path(leaf_hash(p["super_leaf"].encode()), p["super_path"]).hex()
    ok_super = got_super == p["super_root"].lower()
    print(f"cell -> super root: {got_super} "
          f"({'ok' if ok_super else 'MISMATCH vs ' + p['super_root']})")

    ok_reg = True
    if args.registry:
        reg = load_registry(args.registry)
        ok_reg = reg["super_root"].lower() == p["super_root"].lower()
        print(f"registry super-root: {'ok' if ok_reg else 'MISMATCH'} "
              f"(anchors: tsa={reg.get('tsa_class')}, ots={reg.get('ots_status')})")

    ok = ok_cell and ok_leaf and ok_super and ok_reg
    print("RESULT: VALID" if ok else "RESULT: MISMATCH")
    return 0 if ok else 1


def cmd_completeness(args):
    """algo_version 5: verify an export of the trade_completeness cell against its root (given, or taken from the
    registry entry) and print, per exchange, what the exchange's archive holds against what we hold. A number the
    cell does not know (no archive comparison yet, or none possible) is \\N there and '-' here, never 0."""
    if args.registry:
        reg = load_registry(args.registry)
        cell = [c for c in reg["cells"] if (c["venue"], c["channel"]) == COMPLETENESS_CELL]
        if not cell:
            print(f"registry entry holds no {'/'.join(COMPLETENESS_CELL)} cell (algo_version "
                  f"{reg.get('algo_version')}, the cell exists from 5)", file=sys.stderr)
            return 2
        want = cell[0]["root"].lower()
    elif args.root:
        want = args.root.lower()
    else:
        print("give --root or --registry", file=sys.stderr)
        return 2
    got, n = root_of_file(args.rows)
    ok = got == want
    per = {}
    with open(args.rows, "rb") as f:
        for ln in f:
            ln = ln.rstrip(b"\r\n")
            if not ln.strip():
                continue
            v = dict(zip(COMPLETENESS_COLUMNS, ln.decode("utf-8").split("\t")))
            e = per.setdefault(v["exchange"], {"symbols": 0, "status": {}, "archive": 0, "stored": 0,
                                               "backfilled": 0, "missing": 0, "known": True})
            e["symbols"] += 1
            e["status"][v["status"]] = e["status"].get(v["status"], 0) + 1
            e["stored"] += int(v["stored_rows"])
            if v["archive_rows"] == "\\N":
                e["known"] = False
            else:
                e["archive"] += int(v["archive_rows"])
                e["backfilled"] += int(v["backfilled"])
                e["missing"] += int(v["missing"])
    print(f"rows: {n}")
    print(f"computed root: {got}")
    print(f"expected root: {want}")
    print(f"{'exchange':<9} {'status':<28} {'archive':>11} {'stored':>11} {'backfilled':>10} {'missing':>8} "
          f"{'live %':>9}")
    for ex in sorted(per):
        e = per[ex]
        st = ",".join(f"{k}:{c}" for k, c in sorted(e["status"].items()))
        if e["known"] and e["archive"]:
            live = 100 * (e["archive"] - e["backfilled"] - e["missing"]) / e["archive"]
            print(f"{ex:<9} {st:<28} {e['archive']:>11} {e['stored']:>11} {e['backfilled']:>10} "
                  f"{e['missing']:>8} {live:>9.4f}")
        else:
            print(f"{ex:<9} {st:<28} {'-':>11} {e['stored']:>11} {'-':>10} {'-':>8} {'-':>9}")
    print("RESULT: VALID" if ok else "RESULT: MISMATCH")
    return 0 if ok else 1


def cmd_raw(args):
    """Q6 wire-to-row: hash every file in --dir, build the canonical
    '<sha256hex>\\t<filename>' lines and compare the Merkle root against the
    published raw cell root."""
    import os
    lines = []
    for fname in sorted(os.listdir(args.dir)):
        h = hashlib.sha256()
        with open(os.path.join(args.dir, fname), "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}\t{fname}".encode())
    lines.sort()
    got = merkle_root(lines).hex()
    print(f"files: {len(lines)}")
    print(f"computed raw root: {got}")
    print(f"expected raw root: {args.root.lower()}")
    ok = got == args.root.lower()
    print("RESULT: VALID" if ok else "RESULT: MISMATCH")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(prog="qalypto_verify")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cell", help="verify exported rows against a cell root")
    c.add_argument("--rows", required=True, help="TSV export of one cell")
    c.add_argument("--root", required=True, help="expected cell root (hex)")
    c.add_argument("--distinct", action="store_true",
                   help="each distinct line once (qalypto alert cells, algo_version 2; lagebild_evidence, 4)")
    d = sub.add_parser("day", help="verify a registry entry's super-root")
    d.add_argument("--registry", required=True)
    t = sub.add_parser("tst", help="verify the RFC-3161 timestamp token")
    t.add_argument("--registry", required=True)
    t.add_argument("--cafile", required=True, help="TSA CA chain (PEM)")
    o = sub.add_parser("ots", help="verify the OpenTimestamps Bitcoin anchor")
    o.add_argument("--registry", required=True)
    i = sub.add_parser("inclusion", help="verify a single-row inclusion proof")
    i.add_argument("--proof", required=True, help="proof JSON from /proof/inclusion")
    i.add_argument("--registry", help="optional registry entry to pin the super-root")
    m = sub.add_parser("completeness", help="verify a trade_completeness export (algo_version 5) and print it")
    m.add_argument("--rows", required=True, help="TSV export of the qalypto/trade_completeness cell")
    m.add_argument("--root", help="expected cell root (hex)")
    m.add_argument("--registry", help="registry entry of the day (the root is taken from it)")
    r = sub.add_parser("raw", help="verify raw-archive files against a raw cell root")
    r.add_argument("--dir", required=True, help="directory with the day's raw files")
    r.add_argument("--root", required=True, help="expected raw cell root (hex)")
    args = ap.parse_args()
    sys.exit({"cell": cmd_cell, "day": cmd_day, "tst": cmd_tst, "ots": cmd_ots,
              "inclusion": cmd_inclusion, "raw": cmd_raw,
              "completeness": cmd_completeness}[args.cmd](args))


if __name__ == "__main__":
    main()
