export const SENSITIVE_KEY_PATTERN =
  /(api[_-]?key|token|secret|password|passwd|pwd|credential|auth|bearer|private[_-]?key|access[_-]?key|session[_-]?id|cookie|jwt|dsn|connection[_-]?string)/i;

export interface SecretPatternDefinition {
  id: string;
  label: string;
  regex: RegExp;
}

export const SECRET_VALUE_PATTERNS: readonly SecretPatternDefinition[] = [
  { id: 'openai-key', label: 'OpenAI API key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: 'anthropic-key', label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'github-pat', label: 'GitHub Personal Access Token', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { id: 'github-fine-pat', label: 'GitHub Fine-Grained Token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { id: 'aws-access-key', label: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: 'slack-token', label: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'stripe-live-key', label: 'Stripe Live Secret Key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { id: 'google-api-key', label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'jwt-token', label: 'JSON Web Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: 'private-key-pem', label: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { id: 'bearer-token', label: 'Bearer Authorization Token', regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi },
  { id: 'basic-auth', label: 'Basic Authorization Credentials', regex: /\bBasic\s+[A-Za-z0-9+/=]{6,}\b/gi },
];

const GENERIC_KV_SECRET_PATTERN =
  /((?:api[_-]?key|token|secret|password|passwd|pwd|credential|authorization|private[_-]?key|access[_-]?key|session[_-]?id|cookie|dsn|connection[_-]?string)\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)/gi;

const SENSITIVE_CLI_FLAG_INLINE_PATTERN =
  /^(--?(?:api[-_]?key|token|secret|password|passwd|pwd|auth|bearer|access[-_]?key|session[-_]?id|cookie)=)(.+)$/i;

const SENSITIVE_CLI_FLAG_NAME_PATTERN =
  /^--?(?:api[-_]?key|token|secret|password|passwd|pwd|auth|bearer|access[-_]?key|session[-_]?id|cookie)$/i;

const SAFE_DEFAULT_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'COMSPEC',
  'WINDIR',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'TMP',
  'TEMP',
  'TMPDIR',
  'SHELL',
  'TERM',
  'LANG',
  'LC_ALL',
  'NODE_ENV',
  'TZ',
]);

/**
 * Fully redacts a secret value without revealing any prefix or suffix characters.
 */
export const redactSecretValue = (_value?: string): string => '[REDACTED]';

export const redactTextSecrets = (input: string): string => {
  let output = input;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    output = output.replace(pattern.regex, `[REDACTED:${pattern.id}]`);
  }
  output = output.replace(GENERIC_KV_SECRET_PATTERN, (full, prefix: string) => {
    if (full.includes('[REDACTED')) {
      return full;
    }
    return `${prefix}[REDACTED:credential]`;
  });
  return output;
};

export const redactCliArgs = (args: readonly string[]): string[] => {
  const sanitized: string[] = [];
  let redactNext = false;

  for (const arg of args) {
    if (redactNext) {
      sanitized.push('[REDACTED]');
      redactNext = false;
      continue;
    }

    const inlineMatch = SENSITIVE_CLI_FLAG_INLINE_PATTERN.exec(arg);
    if (inlineMatch) {
      sanitized.push(`${inlineMatch[1]}[REDACTED]`);
      continue;
    }

    if (SENSITIVE_CLI_FLAG_NAME_PATTERN.test(arg)) {
      sanitized.push(arg);
      redactNext = true;
      continue;
    }

    sanitized.push(redactTextSecrets(arg));
  }

  return sanitized;
};

export const redactUrlSecrets = (rawUrl: string): string => {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username) parsed.username = '[REDACTED]';
    if (parsed.password) parsed.password = '[REDACTED]';
    for (const [key, value] of parsed.searchParams.entries()) {
      if (SENSITIVE_KEY_PATTERN.test(key) || detectSecretsInText(value).length > 0) {
        parsed.searchParams.set(key, '[REDACTED]');
      }
    }
    return parsed.toString();
  } catch {
    return redactTextSecrets(rawUrl);
  }
};

export const redactRecord = (record: Record<string, string>): Record<string, string> => {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(record)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      sanitized[key] = redactSecretValue(value);
    } else {
      sanitized[key] = redactTextSecrets(value);
    }
  }
  return sanitized;
};

/**
 * Recursively redacts secrets from strings and sensitive-key string properties across any JSON-like value.
 */
export const redactDeep = <T>(value: T): T => {
  const seen = new WeakSet();

  const walk = (node: unknown, keyName?: string): unknown => {
    if (typeof node === 'string') {
      if (keyName && SENSITIVE_KEY_PATTERN.test(keyName) && node.length > 0 && !node.startsWith('[REDACTED')) {
        return '[REDACTED]';
      }
      return redactTextSecrets(node);
    }

    if (node === null || typeof node !== 'object') {
      return node;
    }

    if (seen.has(node)) {
      return '[Circular]';
    }
    seen.add(node);

    if (Array.isArray(node)) {
      return node.map((item) => walk(item));
    }

    const output: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(node)) {
      output[key] = walk(val, key);
    }
    return output;
  };

  return walk(value) as T;
};

export const buildSafeChildEnv = (
  customEnv?: Record<string, string>,
  inheritEnv = false,
): Record<string, string> => {
  const result: Record<string, string> = {};

  if (inheritEnv) {
    for (const [key, value] of Object.entries(process.env)) {
      if (value !== undefined) {
        result[key] = value;
      }
    }
  } else {
    for (const key of SAFE_DEFAULT_ENV_KEYS) {
      const value = process.env[key];
      if (value !== undefined) {
        result[key] = value;
      }
    }
    // Preserve Windows case-insensitive Path if present
    for (const [key, value] of Object.entries(process.env)) {
      if (value !== undefined && SAFE_DEFAULT_ENV_KEYS.has(key.toUpperCase())) {
        result[key] = value;
      }
    }
  }

  if (customEnv) {
    for (const [key, value] of Object.entries(customEnv)) {
      result[key] = value;
    }
  }

  return result;
};

export interface SecretMatch {
  patternId: string;
  label: string;
  redactedMatch: string;
}

export const detectSecretsInText = (text: string): SecretMatch[] => {
  const matches: SecretMatch[] = [];
  for (const pattern of SECRET_VALUE_PATTERNS) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    let match = regex.exec(text);
    while (match !== null) {
      matches.push({
        patternId: pattern.id,
        label: pattern.label,
        redactedMatch: redactSecretValue(match[0]),
      });
      if (!regex.global) break;
      match = regex.exec(text);
    }
  }
  return matches;
};
