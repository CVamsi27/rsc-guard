import { describe, expect, it } from 'vitest';
import { RULE_DEFINITIONS } from '../../src/core/types.js';
import { buildSarifLog } from '../../src/report/sarif.js';

describe('SARIF 2.1.0 formatter', () => {
  it('emits valid SARIF 2.1.0 with schema URI, rules metadata, POSIX URIs, relatedLocations, and fingerprints', () => {
    const sarif = buildSarifLog(
      {
        rootDir: '/repo',
        failOn: 'error',
        ok: false,
        findings: [
          {
            ruleId: 'boundary/server-module-in-client',
            severity: 'error',
            message: 'Leak detected',
            location: { file: 'components/Card.tsx', line: 3, column: 1 },
            fix: 'Remove import',
            chain: ['components/Card.tsx', 'lib/db.ts'],
            fingerprint: 'abc123def4567890',
          },
        ],
        stats: {
          filesScanned: 2,
          clientModules: 1,
          serverActionModules: 0,
          routeHandlers: 0,
          errorCount: 1,
          warningCount: 0,
          suppressedCount: 0,
          durationMs: 12,
        },
        rules: [...RULE_DEFINITIONS],
      },
      '0.1.0',
    );

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.rules.length).toBe(8);
    const r = sarif.runs[0]?.results[0]!;
    expect(r.ruleId).toBe('boundary/server-module-in-client');
    expect(r.level).toBe('error');
    expect(r.locations[0]?.physicalLocation.artifactLocation.uri).toBe('components/Card.tsx');
    expect(r.relatedLocations?.length).toBe(2);
    expect(r.partialFingerprints.primaryLocationLineHash).toBe('abc123def4567890');
  });
});
