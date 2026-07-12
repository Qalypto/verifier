#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""qalypto-verify: independently verify Qalypto market data exports.

Implements the verifier side of the Qalypto Proof Layer Specification
(PROOF_LAYER_SPEC.md, algo_version 1). Python standard library only.
You do not need to trust or even reach any Qalypto system to run this.

Verify a data export against a published cell root:
    python3 qalypto_verify.py cell --rows export.tsv --root <hex>

Verify a day's super-root against its registry entry:
    python3 qalypto_verify.py day --registry 2026-07-01-r0.json

Verify the RFC-3161 timestamp (needs openssl and the TSA's CA chain):
    python3 qalypto_verify.py tst --registry 2026-07-01-r0.json --cafile tsa-chain.pem

Verify the Bitcoin anchor (needs the OpenTimestamps client, `pip install
opentimestamps-client`):
    python3 qalypto_verify.py ots --registry 2026-07-01-r0.json

Verify a single-row inclusion proof (from POST /proof/inclusion):
    python3 qalypto_verify.py inclusion --proof proof.json
    python3 qalypto_verify.py inclusion --proof proof.json --registry 2026-07-05-r0.json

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

ALGO_VERSION = 1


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


def root_of_file(path: str) -> tuple:
    """Canonical lines = raw TSV lines, bytewise-sorted, no trailing newline."""
    with open(path, "rb") as f:
        lines = [ln.rstrip(b"\r\n") for ln in f if ln.strip()]
    lines.sort()
    return merkle_root(lines).hex(), len(lines)


# --- subcommands --------------------------------------------------------------

def cmd_cell(args):
    got, n = root_of_file(args.rows)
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
    if int(reg.get("algo_version", -1)) != ALGO_VERSION:
        print(f"unsupported algo_version {reg.get('algo_version')}", file=sys.stderr)
        return 2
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
    if int(p.get("algo_version", -1)) != ALGO_VERSION:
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
    r = sub.add_parser("raw", help="verify raw-archive files against a raw cell root")
    r.add_argument("--dir", required=True, help="directory with the day's raw files")
    r.add_argument("--root", required=True, help="expected raw cell root (hex)")
    args = ap.parse_args()
    sys.exit({"cell": cmd_cell, "day": cmd_day, "tst": cmd_tst, "ots": cmd_ots,
              "inclusion": cmd_inclusion, "raw": cmd_raw}[args.cmd](args))


if __name__ == "__main__":
    main()
