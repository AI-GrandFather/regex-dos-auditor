/**
 * Step-bounded instrumented backtracking regex VM.
 * Compiles a regex AST into linear NFA bytecode and executes with an explicit
 * backtracking stack and strict step budget, so catastrophic regexes NEVER freeze Node.js.
 */

import * as CS from "./charset.mjs";

const WORD_SET = CS.shorthand("w");

/**
 * Compile a Regex AST into VM bytecode.
 * @param {object} regexAst
 */
export function compileRegex(regexAst) {
  const ctx = {
    code: [],
    zeroMarkCount: 0,
    groupCount: regexAst.groupCount || 0,
    flags: regexAst.flags || "",
  };
  emitNode(ctx, regexAst.body);
  ctx.code.push({ op: "MATCH" });
  return {
    code: ctx.code,
    groupCount: ctx.groupCount,
    zeroMarkCount: ctx.zeroMarkCount,
    flags: ctx.flags,
    pattern: regexAst.pattern,
  };
}

function compileSubAst(node, parentCtx) {
  const sub = {
    code: [],
    zeroMarkCount: 0,
    groupCount: parentCtx.groupCount,
    flags: parentCtx.flags,
  };
  emitNode(sub, node);
  sub.code.push({ op: "MATCH" });
  return sub;
}

function emitNode(ctx, node) {
  if (!node) return;
  switch (node.type) {
    case "Alternation":
      emitAlternation(ctx, node.branches);
      break;
    case "Sequence":
      for (const el of node.elements) emitNode(ctx, el);
      break;
    case "Literal":
    case "Shorthand":
    case "CharClass":
      ctx.code.push({ op: "CHARSET", charset: node.charset });
      break;
    case "Anchor":
      ctx.code.push({ op: "ANCHOR", kind: node.kind });
      break;
    case "Backreference":
      ctx.code.push({ op: "BACKREF", index: node.index || 0 });
      break;
    case "Group":
      emitGroup(ctx, node);
      break;
    case "Quantifier":
      emitQuantifier(ctx, node);
      break;
  }
}

function emitAlternation(ctx, branches) {
  if (branches.length === 0) return;
  if (branches.length === 1) {
    emitNode(ctx, branches[0]);
    return;
  }
  const jmpsToEnd = [];
  for (let i = 0; i < branches.length - 1; i++) {
    const splitIdx = ctx.code.length;
    ctx.code.push({ op: "SPLIT", x: splitIdx + 1, y: -1 });
    emitNode(ctx, branches[i]);
    const jmpIdx = ctx.code.length;
    ctx.code.push({ op: "JMP", target: -1 });
    jmpsToEnd.push(jmpIdx);
    ctx.code[splitIdx].y = ctx.code.length;
  }
  emitNode(ctx, branches[branches.length - 1]);
  const end = ctx.code.length;
  for (const j of jmpsToEnd) ctx.code[j].target = end;
}

function emitGroup(ctx, node) {
  if (node.kind === "capturing" || node.kind === "named") {
    const slot = node.index * 2;
    ctx.code.push({ op: "SAVE", slot });
    emitNode(ctx, node.body);
    ctx.code.push({ op: "SAVE", slot: slot + 1 });
    return;
  }
  if (node.kind === "non-capturing") {
    emitNode(ctx, node.body);
    return;
  }
  if (node.kind === "atomic") {
    const program = compileSubAst(node.body, ctx);
    ctx.code.push({ op: "ATOMIC", program });
    return;
  }
  if (
    node.kind === "lookahead" ||
    node.kind === "neg-lookahead" ||
    node.kind === "lookbehind" ||
    node.kind === "neg-lookbehind"
  ) {
    const program = compileSubAst(node.body, ctx);
    ctx.code.push({ op: "ASSERT", kind: node.kind, program });
  }
}

function emitQuantifier(ctx, node) {
  const req = Math.min(node.min, 64);
  for (let i = 0; i < req; i++) {
    emitNode(ctx, node.body);
  }

  if (node.max === Infinity) {
    if (node.possessive) {
      const sub = compileSubAst(node.body, ctx);
      ctx.code.push({ op: "POSSESSIVE_LOOP", program: sub });
      return;
    }
    const markId = ctx.zeroMarkCount++;
    const loopStart = ctx.code.length;
    const splitIdx = ctx.code.length;
    ctx.code.push({ op: "SPLIT", x: -1, y: -1 });
    const bodyStart = ctx.code.length;
    ctx.code.push({ op: "ZERO_MARK", id: markId });
    emitNode(ctx, node.body);
    ctx.code.push({ op: "ZERO_CHECK", id: markId });
    ctx.code.push({ op: "JMP", target: loopStart });
    const exit = ctx.code.length;
    if (node.greedy) {
      ctx.code[splitIdx].x = bodyStart;
      ctx.code[splitIdx].y = exit;
    } else {
      ctx.code[splitIdx].x = exit;
      ctx.code[splitIdx].y = bodyStart;
    }
    return;
  }

  const optCount = Math.min(node.max - node.min, 64);
  for (let i = 0; i < optCount; i++) {
    const splitIdx = ctx.code.length;
    ctx.code.push({ op: "SPLIT", x: -1, y: -1 });
    const bodyStart = ctx.code.length;
    emitNode(ctx, node.body);
    const after = ctx.code.length;
    if (node.greedy) {
      ctx.code[splitIdx].x = bodyStart;
      ctx.code[splitIdx].y = after;
    } else {
      ctx.code[splitIdx].x = after;
      ctx.code[splitIdx].y = bodyStart;
    }
  }
}

/**
 * Execute compiled regex bytecode against an input string with a strict step budget.
 * @param {object} compiled
 * @param {string} input
 * @param {{ maxSteps?: number, maxStack?: number, anchored?: boolean }} [options]
 */
export function runVM(compiled, input, options = {}) {
  const maxSteps = options.maxSteps ?? 100_000;
  const maxStack = options.maxStack ?? 50_000;
  const anchored = options.anchored ?? false;

  const stats = {
    steps: 0,
    backtracks: 0,
    maxStackDepth: 0,
    aborted: false,
  };

  const startsWithAnchor =
    !compiled.flags.includes("m") &&
    compiled.code.length > 0 &&
    compiled.code[0].op === "ANCHOR" &&
    (compiled.code[0].kind === "^" || compiled.code[0].kind === "A");

  const maxStart = anchored || startsWithAnchor ? 0 : input.length;

  for (let startPos = 0; startPos <= maxStart; startPos++) {
    const res = execAt(compiled, input, startPos, stats, maxSteps, maxStack);
    if (res.matched) {
      return {
        matched: true,
        matchStart: startPos,
        matchEnd: res.endPos,
        steps: stats.steps,
        backtracks: stats.backtracks,
        maxStackDepth: stats.maxStackDepth,
        aborted: false,
      };
    }
    if (stats.aborted) {
      return {
        matched: false,
        matchStart: -1,
        matchEnd: -1,
        steps: stats.steps,
        backtracks: stats.backtracks,
        maxStackDepth: stats.maxStackDepth,
        aborted: true,
      };
    }
  }

  return {
    matched: false,
    matchStart: -1,
    matchEnd: -1,
    steps: stats.steps,
    backtracks: stats.backtracks,
    maxStackDepth: stats.maxStackDepth,
    aborted: false,
  };
}

function execAt(compiled, input, startPos, stats, maxSteps, maxStack) {
  const code = compiled.code;
  const multiline = compiled.flags.includes("m");
  const ignoreCase = compiled.flags.includes("i");
  const capSize = (compiled.groupCount + 1) * 2;
  const zeroSize = compiled.zeroMarkCount;

  const stack = [
    {
      pc: 0,
      pos: startPos,
      caps: capSize > 2 ? new Int32Array(capSize).fill(-1) : null,
      zeros: zeroSize > 0 ? new Int32Array(zeroSize).fill(-1) : null,
    },
  ];

  while (stack.length > 0) {
    if (stack.length > stats.maxStackDepth) stats.maxStackDepth = stack.length;
    const frame = stack.pop();
    let pc = frame.pc;
    let pos = frame.pos;
    let caps = frame.caps;
    let zeros = frame.zeros;

    let failed = false;
    while (!failed) {
      stats.steps++;
      if (stats.steps >= maxSteps) {
        stats.aborted = true;
        return { matched: false, endPos: -1 };
      }

      const inst = code[pc];
      if (!inst) {
        failed = true;
        break;
      }

      switch (inst.op) {
        case "MATCH":
          return { matched: true, endPos: pos };

        case "CHARSET": {
          if (pos >= input.length) {
            failed = true;
            break;
          }
          const cp = input.codePointAt(pos);
          if (!CS.contains(inst.charset, cp)) {
            failed = true;
            break;
          }
          pos += cp > 0xffff ? 2 : 1;
          pc++;
          break;
        }

        case "ANCHOR": {
          if (!checkAnchor(inst.kind, input, pos, multiline)) {
            failed = true;
            break;
          }
          pc++;
          break;
        }

        case "JMP":
          pc = inst.target;
          break;

        case "SPLIT": {
          if (stack.length >= maxStack) {
            stats.aborted = true;
            return { matched: false, endPos: -1 };
          }
          stack.push({
            pc: inst.y,
            pos,
            caps: caps ? caps.slice() : null,
            zeros: zeros ? zeros.slice() : null,
          });
          pc = inst.x;
          break;
        }

        case "SAVE": {
          if (caps) caps[inst.slot] = pos;
          pc++;
          break;
        }

        case "ZERO_MARK": {
          if (zeros) zeros[inst.id] = pos;
          pc++;
          break;
        }

        case "ZERO_CHECK": {
          if (zeros && zeros[inst.id] === pos) {
            failed = true;
            break;
          }
          pc++;
          break;
        }

        case "BACKREF": {
          if (!caps || inst.index <= 0) {
            pc++;
            break;
          }
          const s = caps[inst.index * 2];
          const e = caps[inst.index * 2 + 1];
          if (s === -1 || e === -1) {
            pc++;
            break;
          }
          const ref = input.slice(s, e);
          const slice = input.slice(pos, pos + ref.length);
          const eq = ignoreCase
            ? slice.toLowerCase() === ref.toLowerCase()
            : slice === ref;
          if (!eq) {
            failed = true;
            break;
          }
          pos += ref.length;
          pc++;
          break;
        }

        case "ATOMIC": {
          const subRes = execAt(inst.program, input, pos, stats, maxSteps, maxStack);
          if (stats.aborted) return { matched: false, endPos: -1 };
          if (!subRes.matched) {
            failed = true;
            break;
          }
          pos = subRes.endPos;
          pc++;
          break;
        }

        case "POSSESSIVE_LOOP": {
          while (true) {
            const subRes = execAt(inst.program, input, pos, stats, maxSteps, maxStack);
            if (stats.aborted) return { matched: false, endPos: -1 };
            if (!subRes.matched || subRes.endPos === pos) break;
            pos = subRes.endPos;
          }
          pc++;
          break;
        }

        case "ASSERT": {
          let ok = false;
          if (inst.kind === "lookahead" || inst.kind === "neg-lookahead") {
            const subRes = execAt(inst.program, input, pos, stats, maxSteps, maxStack);
            if (stats.aborted) return { matched: false, endPos: -1 };
            ok = inst.kind === "lookahead" ? subRes.matched : !subRes.matched;
          } else {
            let found = false;
            for (let lbStart = pos; lbStart >= 0; lbStart--) {
              const subRes = execAt(inst.program, input, lbStart, stats, maxSteps, maxStack);
              if (stats.aborted) return { matched: false, endPos: -1 };
              if (subRes.matched && subRes.endPos === pos) {
                found = true;
                break;
              }
            }
            ok = inst.kind === "lookbehind" ? found : !found;
          }
          if (!ok) {
            failed = true;
            break;
          }
          pc++;
          break;
        }

        default:
          failed = true;
          break;
      }
    }

    if (failed && stack.length > 0) {
      stats.backtracks++;
    }
  }

  return { matched: false, endPos: -1 };
}

function checkAnchor(kind, input, pos, multiline) {
  switch (kind) {
    case "^":
      return pos === 0 || (multiline && input[pos - 1] === "\n");
    case "A":
      return pos === 0;
    case "$":
      return pos === input.length || (multiline && input[pos] === "\n");
    case "Z":
    case "z":
      return pos === input.length;
    case "b": {
      const left = pos > 0 && CS.contains(WORD_SET, input.codePointAt(pos - 1));
      const right = pos < input.length && CS.contains(WORD_SET, input.codePointAt(pos));
      return left !== right;
    }
    case "B": {
      const left = pos > 0 && CS.contains(WORD_SET, input.codePointAt(pos - 1));
      const right = pos < input.length && CS.contains(WORD_SET, input.codePointAt(pos));
      return left === right;
    }
    default:
      return true;
  }
}
