import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  defaultPasswordPolicy,
  encodePasswordDeterministically,
  normalizePasswordPolicy,
  passwordPolicyHash,
  type DeterministicPasswordParams,
  type PasswordPolicyInput,
} from '../packages/extension/src/shared/passwordPolicy';

import { webcrypto } from 'node:crypto';

if (!globalThis.crypto?.subtle) {
  globalThis.crypto = webcrypto;
}

interface TestVector {
  id: number;
  description: string;
  input: {
    vinfo: string;
    origin: string;
    uid: string;
    suid: string;
    counter: number;
    policy: PasswordPolicyInput;
  };
  output: {
    password: string;
    counter: number;
    attempt: number;
    metadata: {
      version: number;
      algorithm: string;
      origin: string;
      uid: string;
      suid: string;
      counter: number;
      policyHash: string;
      attempt: number;
    };
  };
}

const testInputs: Array<{ description: string; input: DeterministicPasswordParams }> = [
  {
    description: '01: Standard default policy, counter 0',
    input: {
      vinfo: 'vinfo-secret-seed-value-12345',
      origin: 'https://example.com',
      uid: 'alice@example.com',
      suid: 'suid-service-1',
      counter: 0,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '02: Standard default policy, counter 1',
    input: {
      vinfo: 'vinfo-secret-seed-value-12345',
      origin: 'https://example.com',
      uid: 'alice@example.com',
      suid: 'suid-service-1',
      counter: 1,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '03: Standard default policy, counter 100',
    input: {
      vinfo: 'vinfo-secret-seed-value-12345',
      origin: 'https://example.com',
      uid: 'alice@example.com',
      suid: 'suid-service-1',
      counter: 100,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '04: Unicode characters in all string inputs',
    input: {
      vinfo: '🔑-vinfo-マスターシークレット-öäüß-éè',
      origin: 'https://münchen.de/sub',
      uid: 'ユーザー@例.jp',
      suid: 'suid-🔑-サービス',
      counter: 42,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '05: Empty string values for uid, suid, origin',
    input: {
      vinfo: 'minimal-secret',
      origin: '',
      uid: '',
      suid: '',
      counter: 0,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '06: Long vinfo, uid, origin strings',
    input: {
      vinfo: 'A'.repeat(256),
      origin: 'https://' + 'very-long-domain-name-segment.'.repeat(5) + 'example.com',
      uid: 'very-long-user-identifier-' + '1234567890'.repeat(10) + '@enterprise.org',
      suid: 'suid-long-' + 'abcdef'.repeat(10),
      counter: 7,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '07: Short length policy (min 6, max 8, lower+upper only)',
    input: {
      vinfo: 'vinfo-short-policy',
      origin: 'https://short.org',
      uid: 'bob@short.org',
      suid: 'suid-short',
      counter: 2,
      policy: {
        minLength: 6,
        maxLength: 8,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: false,
        requireSpecial: false,
      },
    },
  },
  {
    description: '08: Long fixed-length policy (64 chars)',
    input: {
      vinfo: 'vinfo-long-policy-64',
      origin: 'https://vault.example.net',
      uid: 'admin@vault.example.net',
      suid: 'suid-vault',
      counter: 5,
      policy: {
        minLength: 64,
        maxLength: 64,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '!@#$%^&*',
      },
    },
  },
  {
    description: '09: Digits-only PIN policy (min 6, max 8)',
    input: {
      vinfo: 'vinfo-pin-digits',
      origin: 'https://bank.example.com',
      uid: 'pinuser@bank.com',
      suid: 'suid-pin',
      counter: 0,
      policy: {
        minLength: 6,
        maxLength: 8,
        requireLowercase: false,
        requireUppercase: false,
        requireDigit: true,
        requireSpecial: false,
        disallowedChars: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*',
      },
    },
  },
  {
    description: '10: Upper and Lower only, no digits, no specials',
    input: {
      vinfo: 'vinfo-alpha-only',
      origin: 'https://alpha.example.com',
      uid: 'charlie@alpha.com',
      suid: 'suid-alpha',
      counter: 3,
      policy: {
        minLength: 16,
        maxLength: 20,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: false,
        requireSpecial: false,
        allowedSpecials: '',
        disallowedChars: '0123456789',
      },
    },
  },
  {
    description: '11: Custom special characters set (_.-+~)',
    input: {
      vinfo: 'vinfo-custom-specials',
      origin: 'https://custom.example.com',
      uid: 'dave@custom.com',
      suid: 'suid-custom',
      counter: 12,
      policy: {
        minLength: 16,
        maxLength: 24,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '_.-+~',
      },
    },
  },
  {
    description: '12: Disallowed confusing characters (iloILO01)',
    input: {
      vinfo: 'vinfo-no-ambiguous',
      origin: 'https://noambig.example.com',
      uid: 'eve@noambig.com',
      suid: 'suid-noambig',
      counter: 4,
      policy: {
        minLength: 18,
        maxLength: 22,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '!@#$%^&*',
        disallowedChars: 'iloILO01',
      },
    },
  },
  {
    description: '13: Forbid whitespace flag active',
    input: {
      vinfo: 'vinfo-forbid-whitespace',
      origin: 'https://nowhitespace.example.com',
      uid: 'frank@nowhitespace.com',
      suid: 'suid-nowhitespace',
      counter: 8,
      policy: {
        minLength: 20,
        maxLength: 25,
        forbidWhitespace: true,
        allowedSpecials: '!@#$%^&*',
      },
    },
  },
  {
    description: '14: Forbidden substrings rejection test',
    input: {
      vinfo: 'vinfo-forbidden-substrings',
      origin: 'https://secure.example.com',
      uid: 'grace@secure.com',
      suid: 'suid-secure',
      counter: 1,
      policy: {
        minLength: 20,
        maxLength: 24,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '!@#$%^&*',
        forbiddenSubstrings: ['admin', 'pass', 'root', 'upspa'],
      },
    },
  },
  {
    description: '15: UID avoidance (UID is checked as forbidden substring)',
    input: {
      vinfo: 'vinfo-uid-avoidance',
      origin: 'https://login.service.com',
      uid: 'SecretAgent',
      suid: 'suid-agent',
      counter: 9,
      policy: {
        minLength: 16,
        maxLength: 20,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '!@#$',
      },
    },
  },
  {
    description: '16: Regex pattern constraint',
    input: {
      vinfo: 'vinfo-pattern-constraint',
      origin: 'https://pattern.example.com',
      uid: 'heidi@pattern.com',
      suid: 'suid-pattern',
      counter: 15,
      policy: {
        minLength: 20,
        maxLength: 20,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: false,
        pattern: '^[A-Za-z0-9]+$',
      },
    },
  },
  {
    description: '17: Legacy parameter field names (minLen, maxLen, requireUpper, etc.)',
    input: {
      vinfo: 'vinfo-legacy-fields',
      origin: 'https://legacy.example.com',
      uid: 'ivan@legacy.com',
      suid: 'suid-legacy',
      counter: 33,
      policy: {
        minLen: 14,
        maxLen: 18,
        requireUpper: true,
        requireLower: true,
        requireDigit: true,
        requireSymbol: true,
        allowedSymbols: '!%?',
      },
    },
  },
  {
    description: '18: 32-byte hex-encoded key as vinfo',
    input: {
      vinfo: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      origin: 'https://hexvinfo.example.org',
      uid: 'judy@hexvinfo.org',
      suid: 'suid-hex-32',
      counter: 77,
      policy: defaultPasswordPolicy(),
    },
  },
  {
    description: '19: Enterprise complex policy with multiple sources and forbidden words',
    input: {
      vinfo: 'vinfo-enterprise-complex',
      origin: 'https://corp.intranet.example.com:8443/auth',
      uid: 'enterprise.user.99@corp.internal',
      suid: 'suid-enterprise-sso',
      counter: 50,
      policy: {
        minLength: 24,
        maxLength: 30,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '!@#$%&*()-_=+',
        disallowedChars: '`~{}[]|\\:;"\'<>,.?/',
        source: ['passwordrules', 'visible-text'],
        forbiddenSubstrings: ['corp', 'enterprise', 'password', 'welcome'],
      },
    },
  },
  {
    description: '20: Maximum allowed length boundary (128 chars)',
    input: {
      vinfo: 'vinfo-max-128-chars',
      origin: 'https://maxlength.example.com',
      uid: 'maxlengthuser@example.com',
      suid: 'suid-maxlength',
      counter: 0,
      policy: {
        minLength: 128,
        maxLength: 128,
        requireLowercase: true,
        requireUppercase: true,
        requireDigit: true,
        requireSpecial: true,
        allowedSpecials: '!@#$%^&*',
      },
    },
  },
];

async function main() {
  const vectors: TestVector[] = [];

  for (let i = 0; i < testInputs.length; i++) {
    const item = testInputs[i];
    const encoded = await encodePasswordDeterministically(item.input);
    const normalized = normalizePasswordPolicy(item.input.policy);
    const pHash = await passwordPolicyHash(normalized);

    vectors.push({
      id: i + 1,
      description: item.description,
      input: {
        vinfo: String(item.input.vinfo),
        origin: item.input.origin,
        uid: item.input.uid,
        suid: item.input.suid,
        counter: item.input.counter,
        policy: item.input.policy,
      },
      output: {
        password: encoded.password,
        counter: encoded.counter,
        attempt: encoded.attempt,
        metadata: {
          version: 1,
          algorithm: 'upspa-hkdf-sha256-policy-v1',
          origin: item.input.origin,
          uid: item.input.uid,
          suid: item.input.suid,
          counter: item.input.counter,
          policyHash: pHash,
          attempt: encoded.attempt,
        },
      },
    });
  }

  const outPath = 'rust-ffi-evidence/01-golden-vectors.json';
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n', 'utf-8');
  console.log(`Generated ${vectors.length} golden vectors to ${outPath}`);
}

main().catch((err) => {
  console.error('Error generating vectors:', err);
  process.exit(1);
});
