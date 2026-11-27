#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * qalypto-verify: independently verify Qalypto market data exports.
 *
 * 1:1 port of qalypto_verify.py (PROOF_LAYER_SPEC.md, algo_version 1 to 5;
 * v2, days from 2026-11-11, adds the cells qalypto|alert_emission and
 * qalypto|alert_delivery, spec section 9; v3, days from 2026-11-12, adds the
 * on-chain record: btc|eth|tron chain_block, btc|chain_btc_flow,
 * eth|tron chain_transfer, qalypto|chain_attribution and
 * qalypto|chain_label_sighting, spec section 10; v4, days from 2026-11-21,
 * adds Lagebild: qalypto|lagebild_evidence, qalypto|lagebild_event and
 * qalypto|lagebild_story, spec section 11; v5, days from 2026-11-27, adds
 * qalypto|trade_completeness: the trades per exchange and symbol against the
 * exchange's own public archive, spec section 12).
 * Node.js standard library only - no dependencies. You do not need to trust
 * or even reach any Qalypto system to run this.
 *
 *   node qalypto-verify.js cell --rows export.tsv --root <hex> [--distinct]
 *     (--distinct: each distinct line once, for a qalypto alert cell of a v2 day and lagebild_evidence)
 *   node qalypto-verify.js day --registry 2026-07-05-r0.json
 *   node qalypto-verify.js inclusion --proof proof.json [--registry <file>]
 *   node qalypto-verify.js raw --dir ./raw/binance/2026-07-07 --root <hex>
 *   node qalypto-verify.js completeness --rows completeness.tsv --registry 2026-11-27-r1.json
 *
 * (tst/ots verification shells out to openssl / the ots client in the Python
 * verifier; use that one for anchor verification.)
 *
 * Exit code 0 = proof valid, 1 = MISMATCH, 2 = usage/input error.
 */

"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const ALGO_VERSIONS = [1, 2, 3, 4, 5];
const ALERT_CELLS = ["alert_delivery", "alert_emission"];     // venue "qalypto", algo_version 2, sorted
const CHAIN_CELLS = ["btc/chain_block", "eth/chain_block", "tron/chain_block", "btc/chain_btc_flow",
    "eth/chain_transfer", "tron/chain_transfer", "qalypto/chain_attribution",
    "qalypto/chain_label_sighting"];                          // algo_version 3
const EVIDENCE_CELLS = ["qalypto/lagebild_evidence", "qalypto/lagebild_event", "qalypto/lagebild_story"];   // 4
const COMPLETENESS_CELL = "qalypto/trade_completeness";                                                 // 5
const COMPLETENESS_COLUMNS = ["day", "exchange", "symbol", "method", "status", "check_status", "archive_source",
    "archive_sha256", "archive_rows", "stored_rows", "backfilled", "missing", "not_in_archive", "checked_at", "note"];
const EXTRA_VENUES = ["qalypto", "btc", "eth", "tron"];       // a chain's raw cell ("btc", "raw") is optional

// the cells a day of this algo_version holds besides the market and raw cells, exactly
function extraCells(algo) {
    const out = new Set();
    if (algo >= 2) ALERT_CELLS.forEach((c) => out.add(`qalypto/${c}`));
    if (algo >= 3) CHAIN_CELLS.forEach((c) => out.add(c));
    if (algo >= 4) EVIDENCE_CELLS.forEach((c) => out.add(c));
    if (algo >= 5) out.add(COMPLETENESS_CELL);
    return out;
}

// --- Merkle, exactly as specified (RFC 6962 style) ---------------------------

function byteSortStrings(xs) {
    return xs.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

function leafHash(line) {
    return crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0]), line])).digest();
}

function nodeHash(left, right) {
    return crypto.createHash("sha256").update(Buffer.concat([Buffer.from([1]), left, right])).digest();
}

function merkleRoot(sortedLines) {
    const peaks = []; // [level, hash]
    for (const line of sortedLines) {
        let h = leafHash(line);
        let lvl = 0;
        while (peaks.length && peaks[peaks.length - 1][0] === lvl) {
            const [, ph] = peaks.pop();
            h = nodeHash(ph, h);
            lvl += 1;
        }
        peaks.push([lvl, h]);
    }
    if (!peaks.length) return crypto.createHash("sha256").update("").digest();
    let h = peaks[peaks.length - 1][1];
    for (let i = peaks.length - 2; i >= 0; i--) h = nodeHash(peaks[i][1], h);
    return h;
}

// Bytewise sort, identical to LC_ALL=C sort
function byteSort(lines) {
    return lines.sort(Buffer.compare);
}

function foldPath(start, pathSteps) {
    let h = start;
    for (const step of pathSteps) {
        const sib = Buffer.from(step.hash, "hex");
        h = step.side === "L" ? nodeHash(sib, h) : nodeHash(h, sib);
    }
    return h;
}

// --- self-test fixture (same as the builders) --------------------------------

const FIXTURE_LINES = ["alpha\t1", "beta\t2", "gamma\t3", "delta\t\\N", "epsilon\t5.5"].map((s) => Buffer.from(s));
const FIXTURE_ROOT = "ebe1d53da93ee7f9091f485302d7e083235e6c1eeea0bb053419b8fe32f071a8";

function selfTest() {
    const got = merkleRoot(byteSort([...FIXTURE_LINES])).toString("hex");
    if (got !== FIXTURE_ROOT) {
        console.error(`merkle fixture FAILED: ${got}`);
        process.exit(2);
    }
}

// --- subcommands --------------------------------------------------------------

function cmdCell(args) {
    const buf = fs.readFileSync(args.rows);
    const lines = [];
    for (const ln of buf.toString("binary").split("\n")) {
        const t = ln.replace(/\r$/, "");
        if (t.trim()) lines.push(Buffer.from(t, "binary"));
    }
    if (args.distinct) {
        const seen = new Set();
        for (let i = lines.length - 1; i >= 0; i--) {
            const k = lines[i].toString("hex");
            if (seen.has(k)) lines.splice(i, 1);
            else seen.add(k);
        }
    }
    byteSort(lines);
    const got = merkleRoot(lines).toString("hex");
    console.log(`rows: ${lines.length}`);
    console.log(`computed root: ${got}`);
    console.log(`expected root: ${args.root.toLowerCase()}`);
    const ok = got === args.root.toLowerCase();
    console.log(ok ? "RESULT: VALID" : "RESULT: MISMATCH");
    return ok ? 0 : 1;
}

function cmdDay(args) {
    const reg = JSON.parse(fs.readFileSync(args.registry, "utf8"));
    const algo = Number(reg.algo_version);
    if (!ALGO_VERSIONS.includes(algo)) {
        console.error(`unsupported algo_version ${reg.algo_version}`);
        return 2;
    }
    const extra = new Set(reg.cells.filter((c) => EXTRA_VENUES.includes(c.venue) && c.channel !== "raw")
        .map((c) => `${c.venue}/${c.channel}`));
    const want = extraCells(algo);
    const missing = byteSortStrings([...want].filter((k) => !extra.has(k)));
    const foreign = byteSortStrings([...extra].filter((k) => !want.has(k)));
    if (missing.length || foreign.length) {
        console.log(`algo_version ${algo} cells: MISMATCH (missing [${missing.join(", ") || "none"}], ` +
            `not of this version [${foreign.join(", ") || "none"}]; v1 holds no alert or chain cell, ` +
            `v2 the alert cells, v3 also the chain cells, v4 also Lagebild, v5 also trade_completeness)`);
        return 1;
    }
    const lines = byteSort(reg.cells.map((c) => Buffer.from(`${c.venue}|${c.channel}|${c.root}|${c.row_count}`)));
    const got = merkleRoot(lines).toString("hex");
    const exp = reg.super_root.toLowerCase();
    console.log(`cells: ${lines.length}`);
    console.log(`computed super-root: ${got}`);
    console.log(`expected super-root: ${exp}`);
    const ok = got === exp;
    console.log(ok ? "RESULT: VALID" : "RESULT: MISMATCH");
    return ok ? 0 : 1;
}

function cmdInclusion(args) {
    const p = JSON.parse(fs.readFileSync(args.proof, "utf8"));
    if (!ALGO_VERSIONS.includes(Number(p.algo_version))) {
        console.error(`unsupported algo_version ${p.algo_version}`);
        return 2;
    }
    const gotCell = foldPath(leafHash(Buffer.from(p.leaf_line, "utf8")), p.cell_path).toString("hex");
    const okCell = gotCell === p.cell_root.toLowerCase();
    console.log(`leaf -> cell root: ${gotCell} (${okCell ? "ok" : "MISMATCH vs " + p.cell_root})`);

    const wantLeaf = `${p.venue}|${p.channel}|${p.cell_root}|${p.cell_row_count}`;
    const okLeaf = p.super_leaf === wantLeaf;
    console.log(`super leaf binds cell: ${okLeaf ? "ok" : "MISMATCH"}`);

    const gotSuper = foldPath(leafHash(Buffer.from(p.super_leaf)), p.super_path).toString("hex");
    const okSuper = gotSuper === p.super_root.toLowerCase();
    console.log(`cell -> super root: ${gotSuper} (${okSuper ? "ok" : "MISMATCH vs " + p.super_root})`);

    let okReg = true;
    if (args.registry) {
        const reg = JSON.parse(fs.readFileSync(args.registry, "utf8"));
        okReg = reg.super_root.toLowerCase() === p.super_root.toLowerCase();
        console.log(`registry super-root: ${okReg ? "ok" : "MISMATCH"} (anchors: tsa=${reg.tsa_class}, ots=${reg.ots_status})`);
    }

    const ok = okCell && okLeaf && okSuper && okReg;
    console.log(ok ? "RESULT: VALID" : "RESULT: MISMATCH");
    return ok ? 0 : 1;
}

// algo_version 5: verify an export of the trade_completeness cell against its root (given, or from the registry
// entry) and print per exchange what the exchange's archive holds against what we hold; an unknown number is \N
// in the cell and '-' here, never 0
function cmdCompleteness(args) {
    let want;
    if (args.registry) {
        const reg = JSON.parse(fs.readFileSync(args.registry, "utf8"));
        const cell = reg.cells.filter((c) => `${c.venue}/${c.channel}` === COMPLETENESS_CELL);
        if (!cell.length) {
            console.error(`registry entry holds no ${COMPLETENESS_CELL} cell (algo_version ${reg.algo_version}, ` +
                "the cell exists from 5)");
            return 2;
        }
        want = cell[0].root.toLowerCase();
    } else if (args.root) {
        want = args.root.toLowerCase();
    } else {
        console.error("give --root or --registry");
        return 2;
    }
    const lines = [];
    for (const ln of fs.readFileSync(args.rows).toString("binary").split("\n")) {
        const t = ln.replace(/\r$/, "");
        if (t.trim()) lines.push(Buffer.from(t, "binary"));
    }
    const per = {};
    for (const b of lines) {
        const f = b.toString("utf8").split("\t");
        const v = Object.fromEntries(COMPLETENESS_COLUMNS.map((c, i) => [c, f[i]]));
        const e = per[v.exchange] || (per[v.exchange] = { status: {}, archive: 0, stored: 0, backfilled: 0,
                                                          missing: 0, known: true });
        e.status[v.status] = (e.status[v.status] || 0) + 1;
        e.stored += Number(v.stored_rows);
        if (v.archive_rows === "\\N") e.known = false;
        else {
            e.archive += Number(v.archive_rows);
            e.backfilled += Number(v.backfilled);
            e.missing += Number(v.missing);
        }
    }
    byteSort(lines);
    const got = merkleRoot(lines).toString("hex");
    console.log(`rows: ${lines.length}`);
    console.log(`computed root: ${got}`);
    console.log(`expected root: ${want}`);
    const pad = (x, n, left) => (left ? String(x).padEnd(n) : String(x).padStart(n));
    console.log(`${pad("exchange", 9, 1)} ${pad("status", 28, 1)} ${pad("archive", 11)} ${pad("stored", 11)} ` +
        `${pad("backfilled", 10)} ${pad("missing", 8)} ${pad("live %", 9)}`);
    for (const ex of Object.keys(per).sort()) {
        const e = per[ex];
        const st = Object.keys(e.status).sort().map((k) => `${k}:${e.status[k]}`).join(",");
        if (e.known && e.archive) {
            const live = (100 * (e.archive - e.backfilled - e.missing) / e.archive).toFixed(4);
            console.log(`${pad(ex, 9, 1)} ${pad(st, 28, 1)} ${pad(e.archive, 11)} ${pad(e.stored, 11)} ` +
                `${pad(e.backfilled, 10)} ${pad(e.missing, 8)} ${pad(live, 9)}`);
        } else {
            console.log(`${pad(ex, 9, 1)} ${pad(st, 28, 1)} ${pad("-", 11)} ${pad(e.stored, 11)} ${pad("-", 10)} ` +
                `${pad("-", 8)} ${pad("-", 9)}`);
        }
    }
    const ok = got === want;
    console.log(ok ? "RESULT: VALID" : "RESULT: MISMATCH");
    return ok ? 0 : 1;
}

function cmdRaw(args) {
    const files = fs.readdirSync(args.dir).sort();
    const lines = [];
    for (const fname of files) {
        const h = crypto.createHash("sha256");
        h.update(fs.readFileSync(path.join(args.dir, fname)));
        lines.push(Buffer.from(`${h.digest("hex")}\t${fname}`));
    }
    byteSort(lines);
    const got = merkleRoot(lines).toString("hex");
    console.log(`files: ${lines.length}`);
    console.log(`computed raw root: ${got}`);
    console.log(`expected raw root: ${args.root.toLowerCase()}`);
    const ok = got === args.root.toLowerCase();
    console.log(ok ? "RESULT: VALID" : "RESULT: MISMATCH");
    return ok ? 0 : 1;
}

// --- main ----------------------------------------------------------------------

function parseArgs(argv) {
    const [cmd, ...rest] = argv;
    const args = { cmd };
    for (let i = 0; i < rest.length; i++) {
        if (!rest[i].startsWith("--")) return null;
        const key = rest[i].slice(2);
        if (key === "distinct") { args.distinct = true; continue; }    // the only flag without a value
        if (rest[i + 1] === undefined) return null;
        args[key] = rest[++i];
    }
    return args;
}

function main() {
    selfTest();
    const args = parseArgs(process.argv.slice(2));
    const usage = "usage: node qalypto-verify.js <cell|day|inclusion|raw|completeness> --<opt> <val> ...";
    if (!args) { console.error(usage); process.exit(2); }
    const need = { cell: ["rows", "root"], day: ["registry"], inclusion: ["proof"], raw: ["dir", "root"],
                   completeness: ["rows"] };
    const cmds = { cell: cmdCell, day: cmdDay, inclusion: cmdInclusion, raw: cmdRaw, completeness: cmdCompleteness };
    if (!cmds[args.cmd] || !(need[args.cmd] || []).every((k) => args[k])) {
        console.error(usage);
        process.exit(2);
    }
    process.exit(cmds[args.cmd](args));
}

main();
