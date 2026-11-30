import { describe, expect, it } from 'vitest';
import {
  classifyEndpointUrl,
  createGuardedFetch,
  isLocalhostHostname,
  isPrivateIpv4,
  isPrivateIpv6,
  validateRemoteEndpoint,
} from '../../src/utils/network.js';
import { SecurityPolicyError } from '../../src/utils/errors.js';

const fetchInputUrl = (input: Parameters<typeof fetch>[0]): string => {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
};

describe('network endpoint validation & SSRF protection', () => {
  it('identifies private IPv4 ranges accurately', () => {
    expect(isPrivateIpv4('10.0.0.1')).toBe(true);
    expect(isPrivateIpv4('172.16.0.1')).toBe(true);
    expect(isPrivateIpv4('172.31.255.254')).toBe(true);
    expect(isPrivateIpv4('192.168.1.10')).toBe(true);
    expect(isPrivateIpv4('127.0.0.1')).toBe(true);
    expect(isPrivateIpv4('169.254.169.254')).toBe(true);
    expect(isPrivateIpv4('8.8.8.8')).toBe(false);
    expect(isPrivateIpv4('172.32.0.1')).toBe(false);
  });

  it('identifies private IPv6 ranges accurately', () => {
    expect(isPrivateIpv6('::1')).toBe(true);
    expect(isPrivateIpv6('fc00::1')).toBe(true);
    expect(isPrivateIpv6('fe80::1')).toBe(true);
    expect(isPrivateIpv6('::ffff:192.168.0.1')).toBe(true);
    expect(isPrivateIpv6('2606:4700:4700::1111')).toBe(false);
  });

  it('identifies localhost hostnames', () => {
    expect(isLocalhostHostname('localhost')).toBe(true);
    expect(isLocalhostHostname('sub.localhost')).toBe(true);
    expect(isLocalhostHostname('127.0.0.1')).toBe(true);
    expect(isLocalhostHostname('[::1]')).toBe(true);
    expect(isLocalhostHostname('example.com')).toBe(false);
  });

  it('always blocks cloud metadata endpoints', () => {
    expect(() => validateRemoteEndpoint('http://169.254.169.254/latest/meta-data')).toThrow(
      SecurityPolicyError,
    );
    expect(() => validateRemoteEndpoint('http://metadata.google.internal/computeMetadata')).toThrow(
      SecurityPolicyError,
    );
  });

  it('blocks private RFC1918 endpoints by default and allows when opted in', () => {
    expect(() => validateRemoteEndpoint('http://10.0.0.5:3000/mcp')).toThrow(SecurityPolicyError);
    expect(() => validateRemoteEndpoint('https://192.168.1.50/mcp')).toThrow(SecurityPolicyError);

    const allowed = validateRemoteEndpoint('https://10.0.0.5:3000/mcp', {
      allowPrivateNetwork: true,
    });
    expect(allowed.isPrivateIp).toBe(true);
    expect(allowed.isHttps).toBe(true);
  });

  it('rejects credentials embedded in URLs and non-HTTP schemes', () => {
    expect(() => classifyEndpointUrl('https://user:pass@example.com/mcp')).toThrow(
      SecurityPolicyError,
    );
    expect(() => classifyEndpointUrl('file:///etc/passwd')).toThrow(SecurityPolicyError);
  });

  it('enforces HTTPS when allowInsecureHttp is false for remote hosts', () => {
    expect(() =>
      validateRemoteEndpoint('http://mcp.example.com/mcp', { allowInsecureHttp: false }),
    ).toThrow(SecurityPolicyError);

    const ok = validateRemoteEndpoint('https://mcp.example.com/mcp', {
      allowInsecureHttp: false,
    });
    expect(ok.isHttps).toBe(true);
  });

  it('refuses a redirect to a metadata address before another request is made', async () => {
    const calls: string[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      calls.push(fetchInputUrl(input));
      expect(init?.redirect).toBe('manual');
      return new Response(null, {
        status: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data' },
      });
    };

    const guarded = createGuardedFetch({
      fetchImpl,
      resolveHost: async () => ['8.8.8.8'],
    });

    await expect(guarded('https://mcp.example.com/mcp')).rejects.toBeInstanceOf(SecurityPolicyError);
    expect(calls).toEqual(['https://mcp.example.com/mcp']);
  });

  it('does not connect when a public hostname resolves to a private address', async () => {
    const fetchImpl: typeof fetch = async () => {
      throw new Error('fetch should not be called');
    };

    const guarded = createGuardedFetch({
      fetchImpl,
      resolveHost: async () => ['169.254.169.254'],
    });

    await expect(guarded('https://mcp.example.com/mcp')).rejects.toBeInstanceOf(SecurityPolicyError);
  });

  it('allows an already-approved localhost endpoint without a DNS lookup', async () => {
    const calls: string[] = [];
    const fetchImpl: typeof fetch = async (input) => {
      calls.push(fetchInputUrl(input));
      return new Response('ok', { status: 200 });
    };

    const guarded = createGuardedFetch({
      fetchImpl,
      resolveHost: async () => {
        throw new Error('localhost must not be resolved');
      },
    });

    const response = await guarded('http://127.0.0.1/mcp');
    expect(response.status).toBe(200);
    expect(calls).toEqual(['http://127.0.0.1/mcp']);
  });
});
