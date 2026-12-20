import type { ScanResult } from '../core/types.js';

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          defaultConfiguration: { level: 'error' | 'warning' };
          helpUri: string;
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: {
            startLine: number;
            startColumn: number;
            endLine?: number;
            endColumn?: number;
          };
        };
      }>;
      relatedLocations?: Array<{
        id: number;
        message: { text: string };
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number; startColumn: number };
        };
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
    }>;
  }>;
}

export function buildSarifLog(result: ScanResult, version = '0.1.0'): SarifLog {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'rsc-guard',
            version,
            informationUri: 'https://github.com/CVamsi27/rsc-guard',
            rules: result.rules.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              defaultConfiguration: { level: r.defaultSeverity },
              helpUri: r.helpUri,
            })),
          },
        },
        results: result.findings.map((f) => {
          const entry: SarifLog['runs'][number]['results'][number] = {
            ruleId: f.ruleId,
            level: f.severity,
            message: { text: f.fix ? `${f.message} Fix: ${f.fix}` : f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.location.file.replace(/\\/g, '/') },
                  region: {
                    startLine: f.location.line,
                    startColumn: f.location.column,
                    ...(f.location.endLine ? { endLine: f.location.endLine } : {}),
                    ...(f.location.endColumn ? { endColumn: f.location.endColumn } : {}),
                  },
                },
              },
            ],
            partialFingerprints: {
              primaryLocationLineHash: f.fingerprint,
            },
          };

          if (f.chain && f.chain.length > 0) {
            entry.relatedLocations = f.chain.map((step, idx) => ({
              id: idx + 1,
              message: { text: `Chain step ${idx + 1}: ${step}` },
              physicalLocation: {
                artifactLocation: {
                  uri: step.includes('/') || step.includes('.') ? step.replace(/\\/g, '/') : f.location.file.replace(/\\/g, '/'),
                },
                region: { startLine: 1, startColumn: 1 },
              },
            }));
          }

          return entry;
        }),
      },
    ],
  };
}

export function formatSarif(result: ScanResult, version = '0.1.0'): string {
  return JSON.stringify(buildSarifLog(result, version), null, 2);
}
