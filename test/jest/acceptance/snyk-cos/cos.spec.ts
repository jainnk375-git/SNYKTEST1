import { runSnykCLI } from '../../util/runSnykCLI';
import {
  fakeServer,
  getFirstIPv4Address,
} from '../../../acceptance/fake-server';
import { resolve, join } from 'path';
import { readFileSync, mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { getAvailableServerPort } from '../../util/getServerPort';

jest.setTimeout(1000 * 60);

// The cos (Continuous Offensive Security / AI pen test) extension talks to the
// hidden API, grouped by resource under the /cos namespace:
//   POST /hidden/tenants/:tenantId/cos/scans                 (scan start)
//   GET  /hidden/tenants/:tenantId/cos/scans                 (scan list)
//   GET  /hidden/tenants/:tenantId/cos/scans/:id             (scan status)
//   POST /hidden/tenants/:tenantId/cos/scans/:id/cancel      (scan cancel)
//   GET  /hidden/tenants/:tenantId/cos/scans/:id/report      (scan report)
//   POST /hidden/tenants/:tenantId/cos/targets               (target create)
//   GET  /hidden/tenants/:tenantId/cos/targets               (target list)
//   GET  /hidden/tenants/:tenantId/cos/findings              (finding list)
//
// Requests are JSON:API (application/vnd.api+json). Passing --tenant-id skips
// the tenant auto-discovery call, so only the resource endpoint is hit.

const tenantId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const scanId = '11111111-2222-3333-4444-555555555555';
const targetId = '66666666-7777-8888-9999-aaaaaaaaaaaa';
const findingId = 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff';

const scansPath = `/api/hidden/tenants/${tenantId}/cos/scans`;
const scanPath = `${scansPath}/${scanId}`;
const targetsPath = `/api/hidden/tenants/${tenantId}/cos/targets`;
const findingsPath = `/api/hidden/tenants/${tenantId}/cos/findings`;

function scanResource(overrides: Record<string, unknown> = {}) {
  return {
    type: 'scan',
    id: scanId,
    attributes: {
      tenant_id: tenantId,
      target_id: targetId,
      target_url: 'https://demo-app.com',
      status: 'running',
      created_at: '2024-10-15T10:00:00Z',
      updated_at: '2024-10-15T10:05:00Z',
      ...overrides,
    },
  };
}

function targetResource(overrides: Record<string, unknown> = {}) {
  return {
    type: 'target',
    id: targetId,
    attributes: {
      tenant_id: tenantId,
      name: 'Demo App',
      url: 'https://demo-app.com',
      created_at: '2024-10-15T10:00:00Z',
      updated_at: '2024-10-15T10:00:00Z',
      ...overrides,
    },
  };
}

function findingResource(overrides: Record<string, unknown> = {}) {
  return {
    type: 'finding',
    id: findingId,
    attributes: {
      tenant_id: tenantId,
      target_id: targetId,
      title: 'SQL Injection',
      category: 'injection',
      severity: 'high',
      endpoint: '/login',
      state: 'open',
      ...overrides,
    },
  };
}

describe('snyk cos (mocked servers only)', () => {
  let server: ReturnType<typeof fakeServer>;
  let env: Record<string, string>;
  let envWithoutAuth: Record<string, string>;
  let tmpDir: string | undefined;

  const projectRoot = resolve(__dirname, '../../../..');
  const configFile = resolve(projectRoot, 'test/fixtures/cos/cos.yaml');
  const invalidConfigFile = resolve(
    projectRoot,
    'test/fixtures/cos/cos_invalid.yaml',
  );

  beforeAll(async () => {
    const baseApi = '/api/v1';
    const ipAddr = getFirstIPv4Address();
    const port = await getAvailableServerPort(process);
    const serverBase = `http://${ipAddr}:${port}`;

    server = fakeServer(baseApi, '123456789');
    await server.listenPromise(port);

    env = {
      ...process.env,
      SNYK_API: `${serverBase}${baseApi}`,
      SNYK_HOST: serverBase,
      SNYK_TOKEN: '123456789',
      SNYK_DISABLE_ANALYTICS: '1',
      SNYK_CFG_ORG: tenantId,
      SNYK_HTTP_PROTOCOL_UPGRADE: '0',
    };
    // Trigger "unauthenticated" regardless of how the extension detects auth:
    // clear the organization scope AND every credential source (token / OAuth),
    // and point at an isolated config dir so persisted credentials can't leak in.
    envWithoutAuth = {
      ...env,
      SNYK_TOKEN: '',
      SNYK_OAUTH_TOKEN: '',
      INTERNAL_OAUTH_TOKEN_STORAGE: '',
      SNYK_CFG_ORG: '',
      SNYK_ORG: '',
      TEST_SNYK_TOKEN: 'UNSET',
      XDG_CONFIG_HOME: mkdtempSync(join(tmpdir(), 'snyk-cos-config-')),
    };
  });

  afterEach(() => {
    jest.resetAllMocks();
    server.restore();
    if (tmpDir) {
      rmSync(tmpDir, { recursive: true, force: true });
      tmpDir = undefined;
    }
  });

  afterAll(() => {
    return new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  // Only matches the hidden /cos endpoints, keeping assertions resilient to the
  // auth/analytics/config requests the CLI makes around them.
  function cosRequests(): { method: string; path: string }[] {
    return server
      .getRequests()
      .filter((req) => req.url?.includes('/hidden/tenants/'))
      .map((req) => ({
        method: req.method as string,
        path: (req.url as string).split('?')[0],
      }));
  }

  describe('experimental gate', () => {
    test('`scan list` requires --experimental', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan list --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('experimental');
      // No API call should be made before the gate.
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('cos scan list', () => {
    test('lists scans in a table', async () => {
      server.setEndpointResponse(scansPath, {
        data: [scanResource()],
        links: { self: scansPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan list --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('ID');
      expect(stdout).toContain('STATUS');
      expect(stdout).toContain(scanId);
      expect(stdout).toContain('running');

      expect(cosRequests()).toEqual([{ method: 'GET', path: scansPath }]);
    });

    test('renders JSON with -o json', async () => {
      server.setEndpointResponse(scansPath, {
        data: [scanResource()],
        links: { self: scansPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan list --experimental --tenant-id=${tenantId} -o json`,
        { env },
      );
      expect(code).toEqual(0);

      const parsed = JSON.parse(stdout);
      expect(parsed.scans).toHaveLength(1);
      expect(parsed.scans[0]).toMatchObject({
        id: scanId,
        status: 'running',
      });
    });

    test('handles an empty result', async () => {
      server.setEndpointResponse(scansPath, {
        data: [],
        links: { self: scansPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan list --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('No scans found.');
    });

    test('surfaces a server error', async () => {
      server.setEndpointResponse(scansPath, {
        errors: [{ status: '500', title: 'Internal Server Error' }],
      });
      server.setEndpointStatusCode(scansPath, 500);

      // --max-attempts=1 disables network retries so the 500 fails fast.
      const { code } = await runSnykCLI(
        `cos scan list --experimental --tenant-id=${tenantId} --max-attempts=1`,
        { env },
      );
      expect(code).toEqual(2);
    });
  });

  describe('cos scan start', () => {
    test('creates a scan for a target', async () => {
      server.setEndpointResponse(scansPath, {
        data: scanResource({ status: 'queued' }),
        links: { self: scanPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan start --target-id=${targetId} --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('Scan started');
      expect(stdout).toContain(scanId);

      expect(cosRequests()).toEqual([{ method: 'POST', path: scansPath }]);
    });

    test('fails without --target-id', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan start --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('--target-id');
      // Validation happens before any API call.
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('cos scan status', () => {
    test('reports the status of a scan', async () => {
      server.setEndpointResponse(scanPath, {
        data: scanResource({ status: 'completed' }),
        links: { self: scanPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan status --experimental --tenant-id=${tenantId} --scan-id=${scanId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('Scan');
      expect(stdout).toContain(scanId);
      expect(stdout).toContain('completed');

      expect(cosRequests()).toEqual([{ method: 'GET', path: scanPath }]);
    });

    test('renders JSON with --json', async () => {
      server.setEndpointResponse(scanPath, {
        data: scanResource({ status: 'completed' }),
        links: { self: scanPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan status --experimental --tenant-id=${tenantId} --scan-id=${scanId} --json`,
        { env },
      );
      expect(code).toEqual(0);

      const parsed = JSON.parse(stdout);
      expect(parsed).toMatchObject({
        id: scanId,
        status: 'completed',
      });
    });

    test('fails without --scan-id', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan status --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('--scan-id');
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('cos scan cancel', () => {
    test('cancels a scan', async () => {
      const cancelPath = `${scanPath}/cancel`;
      server.setEndpointResponse(cancelPath, {
        data: scanResource({ status: 'canceled' }),
        links: { self: scanPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan cancel --experimental --tenant-id=${tenantId} --scan-id=${scanId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('canceled');
      expect(stdout).toContain(scanId);

      expect(cosRequests()).toEqual([{ method: 'POST', path: cancelPath }]);
    });

    test('fails without --scan-id', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan cancel --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('--scan-id');
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('cos scan report', () => {
    test('prints the report JSON', async () => {
      const reportPath = `${scanPath}/report`;
      server.setEndpointResponse(reportPath, {
        data: {
          type: 'scan_report',
          id: scanId,
          attributes: { summary: { issues: 2 }, findings: ['a', 'b'] },
        },
      });

      const { code, stdout } = await runSnykCLI(
        `cos scan report --experimental --tenant-id=${tenantId} --scan-id=${scanId}`,
        { env },
      );
      expect(code).toEqual(0);

      const parsed = JSON.parse(stdout);
      expect(parsed).toMatchObject({
        summary: { issues: 2 },
        findings: ['a', 'b'],
      });

      expect(cosRequests()).toEqual([{ method: 'GET', path: reportPath }]);
    });

    test('writes the report to --output-file', async () => {
      const reportPath = `${scanPath}/report`;
      server.setEndpointResponse(reportPath, {
        data: {
          type: 'scan_report',
          id: scanId,
          attributes: { summary: { issues: 0 } },
        },
      });

      tmpDir = mkdtempSync(join(tmpdir(), 'snyk-cos-'));
      const outFile = join(tmpDir, 'report.json');

      const { code } = await runSnykCLI(
        `cos scan report --experimental --tenant-id=${tenantId} --scan-id=${scanId} --output-file=${outFile}`,
        { env },
      );
      expect(code).toEqual(0);

      const written = JSON.parse(readFileSync(outFile, 'utf-8'));
      expect(written).toMatchObject({ summary: { issues: 0 } });
    });

    test('fails without --scan-id', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan report --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('--scan-id');
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('cos target create', () => {
    test('creates a target from a config file', async () => {
      server.setEndpointResponse(targetsPath, {
        data: targetResource(),
        links: { self: `${targetsPath}/${targetId}` },
      });

      const { code, stdout } = await runSnykCLI(
        `cos target create --experimental --tenant-id=${tenantId} --config=${configFile}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('Target created');
      expect(stdout).toContain(targetId);

      expect(cosRequests()).toEqual([{ method: 'POST', path: targetsPath }]);
    });

    test('fails when the config is missing target.url', async () => {
      const { code } = await runSnykCLI(
        `cos target create --experimental --tenant-id=${tenantId} --config=${invalidConfigFile}`,
        { env },
      );
      expect(code).toEqual(2);
      // Validation happens before any API call.
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('cos target list', () => {
    test('lists targets in a table', async () => {
      server.setEndpointResponse(targetsPath, {
        data: [targetResource()],
        links: { self: targetsPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos target list --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('ID');
      expect(stdout).toContain('NAME');
      expect(stdout).toContain(targetId);
      expect(stdout).toContain('Demo App');

      expect(cosRequests()).toEqual([{ method: 'GET', path: targetsPath }]);
    });

    test('handles an empty result', async () => {
      server.setEndpointResponse(targetsPath, {
        data: [],
        links: { self: targetsPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos target list --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('No targets found.');
    });
  });

  describe('cos finding list', () => {
    test('lists findings in a table', async () => {
      server.setEndpointResponse(findingsPath, {
        data: [findingResource()],
        links: { self: findingsPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos finding list --experimental --tenant-id=${tenantId} --target-id=${targetId}`,
        { env },
      );
      expect(code).toEqual(0);
      expect(stdout).toContain('ID');
      expect(stdout).toContain('SEVERITY');
      expect(stdout).toContain(findingId);
      expect(stdout).toContain('high');

      expect(cosRequests()).toEqual([{ method: 'GET', path: findingsPath }]);
    });

    test('renders JSON with -o json', async () => {
      server.setEndpointResponse(findingsPath, {
        data: [findingResource()],
        links: { self: findingsPath },
      });

      const { code, stdout } = await runSnykCLI(
        `cos finding list --experimental --tenant-id=${tenantId} --target-id=${targetId} -o json`,
        { env },
      );
      expect(code).toEqual(0);

      const parsed = JSON.parse(stdout);
      expect(parsed.findings).toHaveLength(1);
      expect(parsed.findings[0]).toMatchObject({
        id: findingId,
        severity: 'high',
      });
    });

    test('fails without --target-id', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos finding list --experimental --tenant-id=${tenantId}`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('--target-id');
      expect(cosRequests()).toEqual([]);
    });
  });

  describe('error handling', () => {
    test('handles unauthenticated requests', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan list --experimental --tenant-id=${tenantId}`,
        { env: envWithoutAuth },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('Authentication error (SNYK-0005)');
    });

    test('rejects the --org flag', async () => {
      const { code, stdout } = await runSnykCLI(
        `cos scan list --experimental --org=my-org`,
        { env },
      );
      expect(code).toEqual(2);
      expect(stdout).toContain('--org');
    });
  });
});
