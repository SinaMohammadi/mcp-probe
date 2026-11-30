import { lookup } from 'node:dns/promises';
import net from 'node:net';
import { SecurityPolicyError } from './errors.js';

export interface EndpointValidationOptions {
  allowLocalhost?: boolean;
  allowPrivateNetwork?: boolean;
  allowInsecureHttp?: boolean;
}

export interface EndpointClassification {
  url: URL;
  hostname: string;
  isHttps: boolean;
  isLocalhost: boolean;
  isPrivateIp: boolean;
  isCloudMetadata: boolean;
  isIpLiteral: boolean;
}

const CLOUD_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'fd00:ec2::254',
]);

const LOCALHOST_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0']);

const stripIpv6Brackets = (host: string): string => {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  return host;
};

export const isPrivateIpv4 = (ip: string): boolean => {
  const parts = ip.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a = 0, b = 0] = parts;
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  return false;
};

export const isPrivateIpv6 = (ip: string): boolean => {
  const normalized = ip.toLowerCase();
  if (normalized === '::1' || normalized === '::') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // fc00::/7 ULA
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (normalized.startsWith('::ffff:')) {
    const mappedV4 = normalized.slice('::ffff:'.length);
    if (net.isIPv4(mappedV4)) {
      return isPrivateIpv4(mappedV4);
    }
  }
  return false;
};

export const isLocalhostHostname = (hostname: string): boolean => {
  const clean = stripIpv6Brackets(hostname).toLowerCase();
  if (LOCALHOST_HOSTS.has(clean)) return true;
  if (clean.endsWith('.localhost')) return true;
  if (net.isIPv4(clean) && clean.startsWith('127.')) return true;
  return false;
};

export const classifyEndpointUrl = (rawUrl: string): EndpointClassification => {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SecurityPolicyError(`Invalid MCP endpoint URL: "${rawUrl}"`, { url: rawUrl });
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SecurityPolicyError(
      `Unsupported URL protocol "${parsed.protocol}". Only http: and https: are allowed.`,
      { protocol: parsed.protocol },
    );
  }

  if (parsed.username || parsed.password) {
    throw new SecurityPolicyError(
      'Credentials embedded in endpoint URLs are disallowed. Pass authentication via headers instead.',
      { hostname: parsed.hostname },
    );
  }

  const hostname = stripIpv6Brackets(parsed.hostname).toLowerCase();
  const ipVersion = net.isIP(hostname);
  const isIpLiteral = ipVersion !== 0;
  const isLocalhost = isLocalhostHostname(hostname);
  const isCloudMetadata = CLOUD_METADATA_HOSTS.has(hostname);
  const isPrivateIp =
    ipVersion === 4
      ? isPrivateIpv4(hostname)
      : ipVersion === 6
        ? isPrivateIpv6(hostname)
        : hostname.endsWith('.internal') || hostname.endsWith('.local');

  return {
    url: parsed,
    hostname,
    isHttps: parsed.protocol === 'https:',
    isLocalhost,
    isPrivateIp,
    isCloudMetadata,
    isIpLiteral,
  };
};

export const validateRemoteEndpoint = (
  rawUrl: string,
  options: EndpointValidationOptions = {},
): EndpointClassification => {
  const classification = classifyEndpointUrl(rawUrl);
  const allowLocalhost = options.allowLocalhost ?? true;
  const allowPrivateNetwork = options.allowPrivateNetwork ?? false;
  const allowInsecureHttp = options.allowInsecureHttp ?? true;

  if (classification.isCloudMetadata) {
    throw new SecurityPolicyError(
      `Blocked access to cloud metadata endpoint "${classification.hostname}" to prevent SSRF.`,
      { hostname: classification.hostname },
    );
  }

  if (classification.isLocalhost) {
    if (!allowLocalhost) {
      throw new SecurityPolicyError(
        `Localhost endpoint "${classification.hostname}" is disallowed by current security policy.`,
        { hostname: classification.hostname },
      );
    }
    return classification;
  }

  if (classification.isPrivateIp && !allowPrivateNetwork) {
    throw new SecurityPolicyError(
      `Blocked access to private/internal network address "${classification.hostname}". Set allowPrivateNetwork: true only if you explicitly intend to inspect an internal MCP server.`,
      { hostname: classification.hostname },
    );
  }

  if (!classification.isHttps && !allowInsecureHttp) {
    throw new SecurityPolicyError(
      `Insecure HTTP is disallowed for remote endpoint "${classification.hostname}". Use HTTPS or explicitly enable allowInsecureHttp.`,
      { hostname: classification.hostname },
    );
  }

  return classification;
};

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export type HostAddressResolver = (hostname: string) => Promise<readonly string[]>;

const ipProbeUrl = (address: string): string =>
  address.includes(':') ? `http://[${address}]/` : `http://${address}/`;

const defaultResolveHost: HostAddressResolver = async (hostname) => {
  try {
    const records = await lookup(hostname, { all: true, order: 'verbatim' });
    return records.map((record) => record.address);
  } catch {
    return [];
  }
};

/**
 * Rejects a public hostname that resolves to loopback, private, link-local, or cloud-metadata addresses.
 * Localhost names and IP literals are already decided by validateRemoteEndpoint.
 */
export const assertHostnameResolvesToAllowedAddresses = async (
  hostname: string,
  options: EndpointValidationOptions = {},
  resolveHost: HostAddressResolver = defaultResolveHost,
): Promise<void> => {
  const addresses = await resolveHost(hostname);
  for (const address of addresses) {
    validateRemoteEndpoint(ipProbeUrl(address), {
      allowLocalhost: false,
      allowPrivateNetwork: options.allowPrivateNetwork ?? false,
      allowInsecureHttp: true,
    });
  }
};

const requestUrlOf = (input: Parameters<typeof fetch>[0]): string => {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
};

export interface GuardedFetchOptions extends EndpointValidationOptions {
  fetchImpl?: typeof fetch;
  resolveHost?: HostAddressResolver;
}

/**
 * Fetch wrapper that re-checks every request URL and redirect target against the SSRF policy.
 * Redirects are not followed by the underlying fetch; a blocked Location throws before another hop.
 */
export const createGuardedFetch = (options: GuardedFetchOptions = {}): typeof fetch => {
  const fetchImpl = options.fetchImpl ?? fetch;
  const resolveHost = options.resolveHost ?? defaultResolveHost;
  const policy: EndpointValidationOptions = {
    allowLocalhost: options.allowLocalhost,
    allowPrivateNetwork: options.allowPrivateNetwork,
    allowInsecureHttp: options.allowInsecureHttp,
  };
  const dnsChecks = new Map<string, Promise<void>>();

  const assertRequestAllowed = async (rawUrl: string): Promise<void> => {
    const classification = validateRemoteEndpoint(rawUrl, policy);
    if (classification.isIpLiteral || classification.isLocalhost) return;

    let pending = dnsChecks.get(classification.hostname);
    if (!pending) {
      pending = assertHostnameResolvesToAllowedAddresses(classification.hostname, policy, resolveHost);
      dnsChecks.set(classification.hostname, pending);
    }
    await pending;
  };

  return async (input, init) => {
    const url = requestUrlOf(input);
    await assertRequestAllowed(url);

    const response = await fetchImpl(input, { ...init, redirect: 'manual' });
    if (!REDIRECT_STATUSES.has(response.status)) return response;

    const location = response.headers.get('location');
    if (!location) return response;

    try {
      await assertRequestAllowed(new URL(location, url).toString());
    } catch (error) {
      await response.body?.cancel().catch(() => undefined);
      throw error;
    }

    return response;
  };
};
