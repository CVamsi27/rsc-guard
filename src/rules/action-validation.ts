import { collectCalleeChain, makeFingerprint, makeLocation, type ProjectContext } from '../core/graph.js';
import type { Finding, GuardConfig } from '../core/types.js';
import { collectServerActions, detectMutatingSink } from './action-auth.js';

const VALIDATION_CALLEE_RE = /^(parse|safeParse|parseAsync|safeParseAsync|validate|validateSync|validateOrReject|assert|assertSchema|checkSchema)$/i;
const SCHEMA_WRAPPER_RE = /\.(schema|inputSchema|input)\s*\(/;

export function runActionValidationRule(ctx: ProjectContext, config: GuardConfig): Finding[] {
  const findings: Finding[] = [];
  const actions = collectServerActions(ctx);
  const customValidators = new Set(config.validationFunctions);

  for (const action of actions) {
    // Ignore actions with no meaningful input parameters (`()`, `(_prev, ...)`).
    const activeParams = action.params.filter((p, idx) => {
      const name = p.name.getText(action.mod.sourceFile);
      if (name.startsWith('_')) return false;
      // Ignore React useActionState's `prevState` when a second FormData parameter follows.
      if (idx === 0 && action.params.length >= 2 && /^(prev|previous|initial)?state$/i.test(name)) {
        return false;
      }
      return true;
    });
    if (activeParams.length === 0) continue;

    // Recognize schema-builder wrappers (e.g., next-safe-action `.schema(...)` / zsa `.input(...)`).
    if (action.wrapperText && SCHEMA_WRAPPER_RE.test(action.node.getText(action.mod.sourceFile))) {
      continue;
    }

    const chain = collectCalleeChain(action.node, ctx.checker, ctx.modules, 4);
    const sink = detectMutatingSink(chain, ctx.checker);
    if (!sink) continue;

    let validated = false;
    for (const callee of chain.calleeNames) {
      const leaf = callee.split('.').pop() ?? callee;
      if (customValidators.has(callee) || customValidators.has(leaf)) {
        validated = true;
        break;
      }
      if (VALIDATION_CALLEE_RE.test(leaf)) {
        // Avoid matching `JSON.parse` or `Date.parse` or `Number.parseInt` as schema validation.
        if (leaf === 'parse' && /^(JSON|Date|Number|URL|path|querystring)$/i.test(callee.split('.')[0] ?? '')) {
          continue;
        }
        validated = true;
        break;
      }
    }
    if (validated) continue;

    const loc = makeLocation(action.mod.sourceFile, action.locationNode, action.mod.relPath);
    const message = `Server Action "${action.name}" accepts input parameter(s) and mutates state (${sink}) without schema validation.`;
    findings.push({
      ruleId: 'action/missing-input-validation',
      severity: 'warning',
      message,
      location: loc,
      evidence: action.name,
      fix: 'Validate action inputs with a schema library (e.g., Zod safeParse, Valibot v.parse, Yup, or next-safe-action) before mutating state.',
      fingerprint: makeFingerprint('action/missing-input-validation', action.mod.relPath, loc.line, message),
    });
  }

  return findings;
}
