#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * qalypto-verify: independently verify Qalypto market data exports.
 *
 * 1:1 port of qalypto_verify.py (PROOF_LAYER_SPEC.md, algo_version 1).
 * Node.js standard library only - no dependencies. You do not need to trust
 * or even reach any Qalypto system to run this.
 *
 *   node qalypto-verify.js cell --rows export.tsv --root <hex>
 *   node qalypto-verify.js day --registry 2026-07-05-r0.json
 *   node qalypto-verify.js inclusion --proof proof.json [--registry <file>]
 *   node qalypto-verify.js raw --dir ./raw/binance/2026-07-07 --root <hex>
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

const ALGO_VERSION = 1;

// --- Merkle, exactly as specified (RFC 6962 style) ---------------------------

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
    if (Number(reg.algo_version) !== ALGO_VERSION) {
        console.error(`unsupported algo_version ${reg.algo_version}`);
        return 2;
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
    if (Number(p.algo_version) !== ALGO_VERSION) {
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
    for (let i = 0; i < rest.length; i += 2) {
        if (!rest[i].startsWith("--") || rest[i + 1] === undefined) return null;
        args[rest[i].slice(2)] = rest[i + 1];
    }
    return args;
}

function main() {
    selfTest();
    const args = parseArgs(process.argv.slice(2));
    const usage = "usage: node qalypto-verify.js <cell|day|inclusion|raw> --<opt> <val> ...";
    if (!args) { console.error(usage); process.exit(2); }
    const need = { cell: ["rows", "root"], day: ["registry"], inclusion: ["proof"], raw: ["dir", "root"] };
    const cmds = { cell: cmdCell, day: cmdDay, inclusion: cmdInclusion, raw: cmdRaw };
    if (!cmds[args.cmd] || !(need[args.cmd] || []).every((k) => args[k])) {
        console.error(usage);
        process.exit(2);
    }
    process.exit(cmds[args.cmd](args));
}

main();
