// node eval/show.mjs <run.jsonl> [maxChars] — prints the run's output (run_finished.output).
import { readFileSync } from "node:fs";
const ev = readFileSync(process.argv[2], "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const d = ev.find((e) => e.event === "run_finished");
console.log(d.status, d.error ?? "");
console.log(JSON.stringify(d.output, null, 1).slice(0, Number(process.argv[3] ?? 20000)));
