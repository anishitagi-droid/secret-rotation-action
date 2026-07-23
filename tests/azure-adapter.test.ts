import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ClientSecretCredential } from '@azure/identity';
import { AzureAdAdapter } from '../src/rotation/azure.js';
import { UnsupportedRotationError } from '../src/rotation/adapter.js';
import type { DetectionContext } from '../src/rotation/adapter.js';

function fakeCredential(): ClientSecretCredential {
  return {
    getToken: async () => ({ token: 'fake-graph-token', expiresOnTimestamp: Date.now() + 3600_000 }),
  } as unknown as ClientSecretCredential;
}

function jsonResponse(body: unknown, ok = true, status = 200): Response {
  return { ok, status, json: async () => body, text: async () => JSON.stringify(body) } as unknown as Response;
}

const CONTEXT_NO_APP_ID: DetectionContext = { matchedText: 'some-leaked-secret-value', fileContent: '' };
const CONTEXT_WITH_APP_ID: DetectionContext = { ...CONTEXT_NO_APP_ID, applicationObjectId: 'app-object-id-123' };

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('AzureAdAdapter.validateCredential', () => {
  it('always returns "unknown" — Graph has no way to check a secret value', async () => {
    const adapter = new AzureAdAdapter(fakeCredential());
    expect(await adapter.validateCredential()).toBe('unknown');
  });
});

describe('AzureAdAdapter.createReplacementCredential', () => {
  it('throws UnsupportedRotationError when applicationObjectId is missing', async () => {
    const adapter = new AzureAdAdapter(fakeCredential());
    await expect(adapter.createReplacementCredential(CONTEXT_NO_APP_ID)).rejects.toThrow(UnsupportedRotationError);
  });

  it('POSTs to addPassword and returns a Key Vault ref plus the raw secret', async () => {
    const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
      expect(url).toBe('https://graph.microsoft.com/v1.0/applications/app-object-id-123/addPassword');
      expect(init.method).toBe('POST');
      const body = JSON.parse(init.body as string) as { passwordCredential: { displayName: string } };
      expect(body.passwordCredential.displayName).toMatch(/^auto-rotated-/);
      return jsonResponse({ keyId: 'key-abc', secretText: 'brandNewAzureSecretValue' });
    });
    vi.stubGlobal('fetch', fetchMock);

    const adapter = new AzureAdAdapter(fakeCredential());
    const replacement = await adapter.createReplacementCredential(CONTEXT_WITH_APP_ID);

    expect(replacement.ref).toBe('azure-keyvault:app-object-id-123/client-secret/key-abc');
    expect(replacement.rawSecretForDeployment).toBe('brandNewAzureSecretValue');
  });

  it('throws when Graph returns an incomplete credential', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ keyId: 'key-abc' })));
    const adapter = new AzureAdAdapter(fakeCredential());
    await expect(adapter.createReplacementCredential(CONTEXT_WITH_APP_ID)).rejects.toThrow(
      'did not return a complete credential',
    );
  });

  it('surfaces a non-ok Graph response with status code in the error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'forbidden' }, false, 403)));
    const adapter = new AzureAdAdapter(fakeCredential());
    await expect(adapter.createReplacementCredential(CONTEXT_WITH_APP_ID)).rejects.toThrow(/403/);
  });
});

describe('AzureAdAdapter.revokeCredential', () => {
  it('throws UnsupportedRotationError for missing applicationObjectId', async () => {
    const adapter = new AzureAdAdapter(fakeCredential());
    await expect(adapter.revokeCredential(CONTEXT_NO_APP_ID)).rejects.toThrow(UnsupportedRotationError);
  });

  it('throws UnsupportedRotationError even with a valid applicationObjectId (documented limitation)', async () => {
    // Deliberately not stubbing fetch: revokeCredential must never attempt a network call —
    // it should fail fast on the missing-keyId limitation before doing anything else.
    const adapter = new AzureAdAdapter(fakeCredential());
    await expect(adapter.revokeCredential(CONTEXT_WITH_APP_ID)).rejects.toThrow(UnsupportedRotationError);
    await expect(adapter.revokeCredential(CONTEXT_WITH_APP_ID)).rejects.toThrow(/keyId/);
  });
});

describe('AzureAdAdapter.deliverReplacementCredential', () => {
  const replacement = { ref: 'azure-keyvault:app-object-id-123/client-secret/key-abc', rawSecretForDeployment: 'brandNewAzureSecretValue' };

  it('throws a clear config error when no Key Vault name is configured, rather than silently doing nothing', async () => {
    const adapter = new AzureAdAdapter(fakeCredential());
    await expect(
      adapter.deliverReplacementCredential(CONTEXT_WITH_APP_ID, replacement),
    ).rejects.toThrow(UnsupportedRotationError);
    await expect(
      adapter.deliverReplacementCredential(CONTEXT_WITH_APP_ID, replacement),
    ).rejects.toThrow(/Key Vault/);
  });

  it('PUTs the raw secret value to the configured vault under a sanitized secret name', async () => {
    const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
      expect(url).toBe(
        'https://my-team-vault.vault.azure.net/secrets/client-secret-app-object-id-123-key-abc?api-version=7.4',
      );
      expect(init.method).toBe('PUT');
      const body = JSON.parse(init.body as string) as { value: string };
      expect(body.value).toBe('brandNewAzureSecretValue');
      return jsonResponse({ id: 'https://my-team-vault.vault.azure.net/secrets/client-secret-app-object-id-123-key-abc' });
    });
    vi.stubGlobal('fetch', fetchMock);

    const adapter = new AzureAdAdapter(fakeCredential(), 'my-team-vault');
    await adapter.deliverReplacementCredential(CONTEXT_WITH_APP_ID, replacement);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('surfaces a non-ok Key Vault response with status code in the error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'forbidden' }, false, 403)));
    const adapter = new AzureAdAdapter(fakeCredential(), 'my-team-vault');
    await expect(adapter.deliverReplacementCredential(CONTEXT_WITH_APP_ID, replacement)).rejects.toThrow(/403/);
  });
});
