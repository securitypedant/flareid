// Terminal prompts for the interactive installer (scripts/deploy.mjs), with no
// dependencies. Every prompt takes a default, shown in brackets and used on a
// bare Enter. Secrets are read with echo off.

import { createInterface } from "node:readline";

const useColour = process.stdout.isTTY && !process.env.NO_COLOR;
const dim = (s) => (useColour ? `\u001b[2m${s}\u001b[0m` : s);
const bold = (s) => (useColour ? `\u001b[1m${s}\u001b[0m` : s);

export const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY);

function readLine(question) {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

/** A free-text answer; `validate` returns an error string to ask again. */
export async function ask(label, { def = "", help = "", validate } = {}) {
  if (help) console.log(`  ${dim(help)}`);
  for (;;) {
    const answer = (await readLine(`  ${bold(label)}${def ? ` ${dim(`[${def}]`)}` : ""}: `)).trim() || def;
    const problem = validate ? validate(answer) : "";
    if (!problem) return answer;
    console.log(`  ${problem}`);
  }
}

/** Yes/no, defaulting as given. */
export async function confirm(label, def = true) {
  for (;;) {
    const answer = (await readLine(`  ${bold(label)} ${dim(def ? "[Y/n]" : "[y/N]")}: `)).trim().toLowerCase();
    if (!answer) return def;
    if (["y", "yes"].includes(answer)) return true;
    if (["n", "no"].includes(answer)) return false;
  }
}

/** Picks one of `options` ({ label, value, hint? }) by number. */
export async function choose(label, options, def = 0) {
  console.log(`  ${bold(label)}`);
  options.forEach((o, i) => console.log(`    ${i + 1}) ${o.label}${o.hint ? `  ${dim(o.hint)}` : ""}`));
  for (;;) {
    const answer = (await readLine(`  ${dim(`Choose 1-${options.length}`)} ${dim(`[${def + 1}]`)}: `)).trim();
    const n = answer ? Number(answer) : def + 1;
    if (Number.isInteger(n) && n >= 1 && n <= options.length) return options[n - 1].value;
  }
}

/**
 * A secret, typed without echo. A blank answer returns "" (the caller decides
 * whether that means "skip" or "generate one").
 */
export function askSecret(label, { help = "" } = {}) {
  if (help) console.log(`  ${dim(help)}`);
  return new Promise((resolve) => {
    const stdin = process.stdin;
    process.stdout.write(`  ${bold(label)}: `);
    let value = "";
    const wasRaw = stdin.isRaw;
    stdin.setRawMode?.(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") {
          stdin.setRawMode?.(wasRaw);
          stdin.pause();
          stdin.off("data", onData);
          process.stdout.write(value ? ` ${dim(`(${value.length} characters)`)}\n` : "\n");
          resolve(value.trim());
          return;
        }
        if (ch === "\u0003") {
          stdin.setRawMode?.(wasRaw);
          process.stdout.write("\n");
          process.exit(130);
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else if (ch >= " ") value += ch;
      }
    };
    stdin.on("data", onData);
  });
}
