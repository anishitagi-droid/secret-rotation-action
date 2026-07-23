import { afterEach, describe, expect, it, vi } from 'vitest';
import type { GoogleAuth } from 'google-auth-library';
import { GcpIamAdapter } from '../src/rotation/gcp.js';
import type { DetectionContext } from '../src/rotation/adapter.js';

const VALID_KEY_JSON = JSON.stringify({
  project_id: 'my-project',
  client_email: 'bot@my-project.iam.gserviceaccount.com',
  private_key_id: 'abc123',
  private_key: '-----BEGIN PRIVATE KEY-----fake-----END PRIVATE KEY-----',
});

function fakeAuth(): GoogleAuth {
  return {
    getClient: async () => ({ getAccessToken: async () => ({ token: 'fake-token' }) }),
  } as unknown as GoogleAuth;
}

function jsonResponse(body: unknown, ok = true, status = 200): Response {
  return {
    ok,
    status,
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('GcpIamAdapter', () => {
  it('rejects fileContent that is not valid JSON', async () => {
    const adapter = new GcpIamAdapter(fakeAuth());
    const context: DetectionContext = { matchedText: 'irrelevant', fileContent: 'not json at all' };
    await expect(adapter.createReplacementCredential(context)).rejects.toThrow('not valid JSON');
  });

  it('rejects JSON missing required service account fields', async () => {
    const adapter = new GcpIamAdapter(fakeAuth());
    const context: DetectionContext = { matchedText: 'irrelevant', fileContent: JSON.stringify({ foo: 'bar' }) };
    await expect(adapter.createReplacementCredential(context)).rejects.toThrow('project_id/client_email/private_key_id');
  });

  it('creates a replacement key and decodes the base64 private key data', async () => {
    const newKeyJson = JSON.stringify({ type: 'service_account', private_key: 'new-key-material' });
    const fetchMock = vi.fn(async (url: string) => {
      expect(url).toBe(
        'https://iam.googleapis.com/v1/projects/my-project/serviceAccounts/bot@my-project.iam.gserviceaccount.com/keys',
      );
      return jsonResponse({ name: 'keys/xyz', privateKeyData: Buffer.from(newKeyJson).toString('base64') });
    });
    vi.stubGlobal('fetch', fetchMock);

    const adapter = new GcpIamAdapter(fakeAuth());
    const replacement = await adapter.createReplacementCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON });

    expect(replacement.ref).toBe('gcp-secretmanager:bot@my-project.iam.gserviceaccount.com/key');
    expect(replacement.rawSecretForDeployment).toBe(newKeyJson);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('throws when GCP returns an incomplete key response', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ name: 'keys/xyz' })));
    const adapter = new GcpIamAdapter(fakeAuth());
    await expect(
      adapter.createReplacementCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON }),
    ).rejects.toThrow('did not return a complete new key');
  });

  it('surfaces a non-ok response as an error including the response body', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'permission denied' }, false, 403)));
    const adapter = new GcpIamAdapter(fakeAuth());
    await expect(
      adapter.createReplacementCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON }),
    ).rejects.toThrow(/403/);
  });

  it('validateCredential returns true when the key is not disabled', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ disabled: false })));
    const adapter = new GcpIamAdapter(fakeAuth());
    expect(await adapter.validateCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON })).toBe(true);
  });

  it('validateCredential returns false when the key is disabled', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ disabled: true })));
    const adapter = new GcpIamAdapter(fakeAuth());
    expect(await adapter.validateCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON })).toBe(false);
  });

  it('validateCredential returns false when the lookup fails (e.g. key already deleted)', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'not found' }, false, 404)));
    const adapter = new GcpIamAdapter(fakeAuth());
    expect(await adapter.validateCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON })).toBe(false);
  });

  it('validateCredential returns "unknown" (not false) on a non-404 failure, since that is not evidence the key is dead', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'permission denied' }, false, 403)));
    const adapter = new GcpIamAdapter(fakeAuth());
    expect(await adapter.validateCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON })).toBe('unknown');
  });

  it('validateCredential returns "unknown" on a network-level failure with no HTTP status at all', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('fetch failed');
      }),
    );
    const adapter = new GcpIamAdapter(fakeAuth());
    expect(await adapter.validateCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON })).toBe('unknown');
  });

  it('revokeCredential issues a DELETE to the specific key URL', async () => {
    const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
      expect(init.method).toBe('DELETE');
      return jsonResponse({});
    });
    vi.stubGlobal('fetch', fetchMock);
    const adapter = new GcpIamAdapter(fakeAuth());
    await adapter.revokeCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON });

    const [url] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(
      'https://iam.googleapis.com/v1/projects/my-project/serviceAccounts/bot@my-project.iam.gserviceaccount.com/keys/abc123',
    );
  });

  describe('deliverReplacementCredential', () => {
    const replacement = { ref: 'gcp-secretmanager:bot@my-project.iam.gserviceaccount.com/key', rawSecretForDeployment: 'new-key-json' };
    const expectedSecretId = 'svc-account-key-bot-my-project-iam-gserviceaccount-com';

    it('adds a new version directly when the secret container already exists', async () => {
      const calls: string[] = [];
      const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
        calls.push(`${init.method} ${url}`);
        if ((init.method ?? 'GET') === 'GET') return jsonResponse({ name: `secrets/${expectedSecretId}` });
        return jsonResponse({ name: `${expectedSecretId}/versions/2` });
      });
      vi.stubGlobal('fetch', fetchMock);

      const adapter = new GcpIamAdapter(fakeAuth());
      await adapter.deliverReplacementCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON }, replacement);

      expect(calls).toEqual([
        `GET https://secretmanager.googleapis.com/v1/projects/my-project/secrets/${expectedSecretId}`,
        `POST https://secretmanager.googleapis.com/v1/projects/my-project/secrets/${expectedSecretId}:addVersion`,
      ]);
      const addVersionCall = fetchMock.mock.calls[1] as [string, RequestInit];
      const body = JSON.parse(addVersionCall[1].body as string) as { payload: { data: string } };
      expect(Buffer.from(body.payload.data, 'base64').toString('utf8')).toBe('new-key-json');
    });

    it('creates the secret container first when it does not exist yet, then adds the version', async () => {
      const calls: string[] = [];
      const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
        const method = init.method ?? 'GET';
        calls.push(`${method} ${url}`);
        if (method === 'GET') return jsonResponse({ error: 'not found' }, false, 404);
        if (url.includes(':addVersion')) return jsonResponse({ name: `${expectedSecretId}/versions/1` });
        return jsonResponse({ name: `secrets/${expectedSecretId}` });
      });
      vi.stubGlobal('fetch', fetchMock);

      const adapter = new GcpIamAdapter(fakeAuth());
      await adapter.deliverReplacementCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON }, replacement);

      expect(calls).toEqual([
        `GET https://secretmanager.googleapis.com/v1/projects/my-project/secrets/${expectedSecretId}`,
        `POST https://secretmanager.googleapis.com/v1/projects/my-project/secrets?secretId=${expectedSecretId}`,
        `POST https://secretmanager.googleapis.com/v1/projects/my-project/secrets/${expectedSecretId}:addVersion`,
      ]);
    });

    it('propagates a non-404 failure from the existence check rather than attempting to create over it', async () => {
      vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'permission denied' }, false, 403)));
      const adapter = new GcpIamAdapter(fakeAuth());
      await expect(
        adapter.deliverReplacementCredential({ matchedText: 'x', fileContent: VALID_KEY_JSON }, replacement),
      ).rejects.toThrow(/403/);
    });
  });
});
