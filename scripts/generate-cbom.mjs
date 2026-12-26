#!/usr/bin/env node

/**
 * generate-cbom.mjs: writes the inventory of every cryptographic use in this
 * repository, as a CycloneDX document with cryptographic properties
 * (cbom.cdx.json) and as a page for a reader (docs/cryptography-inventory.md).
 * The form is the one secretless-ai uses, so the two can be read side by side.
 *
 * Usage: node scripts/generate-cbom.mjs            write both files
 *        node scripts/generate-cbom.mjs --check    write nothing; exit 1 when
 *                                                  a committed file differs
 *        node scripts/generate-cbom.mjs --json     print the uses, write nothing
 *        ... --root <dir>                          read and write under <dir>
 *
 * What is read, and how each use is marked (`origin`):
 *
 *   program         src/, scripts/ and shim/, with the TypeScript parser: every
 *                   call or mention of a function of the platform crypto module
 *                   (`crypto`, `node:crypto`, the global Web Crypto object), of
 *                   a package whose purpose is cryptography, of a module that
 *                   carries TLS (`https`, `tls`, `http2`), every `fetch` call,
 *                   and every option that sets a TLS version, suite or check.
 *   dependency      the same, in the file of each package in `dependencies`
 *                   that the source loads (for `@opena2a/aim-sdk/arp`, the file
 *                   its package.json gives `require`). That file is another
 *                   party's code that runs inside this package.
 *   test            the same, in test/, but for `fetch`: the tests call it on
 *                   loopback addresses, and a call there sets nothing.
 *   detection rule  rules that look for other people's keys and tokens: the
 *                   rules of .gitleaks.toml, and the patterns in a dependency
 *                   file whose description names a key, token or password.
 *                   A rule runs no algorithm. The text it matches is not copied.
 *   lockfile        the `integrity` digests of package-lock.json, one row for
 *                   each algorithm.
 *   build           .github/workflows: a digest check of a download, a publish
 *                   with provenance, and actions named by commit id.
 *
 * What a parser cannot see is what a result protects, how long that must stay
 * trusted, whether the data names the algorithm, and how the algorithm would
 * be replaced. Those are read from scripts/crypto-uses.json, keyed by file,
 * enclosing function and function called, never by line. A use in the program
 * with no record is listed as "not recorded", and a record that matches no
 * use stops this program.
 *
 * The version of a library is read from package-lock.json. What a library
 * offers for post-quantum or hybrid use is read from the `exports` of the
 * package.json of the locked version in node_modules, and is "not verified"
 * where that cannot be read.
 *
 * The same source gives the same bytes: no timestamp, no serial number, no
 * network, uses in the order of origin, file, line and column.
 *
 * test/crypto-inventory.test.mjs runs `--check`, so a use that is added,
 * removed or moved without a regeneration fails `npm test`. The `version`
 * script of package.json runs this program, because cbom.cdx.json carries the
 * version of the package.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Where the files are committed, relative to the root of the repository. */
export const CBOM_PATH = 'cbom.cdx.json';
export const TABLE_PATH = 'docs/cryptography-inventory.md';
export const USES_PATH = 'scripts/crypto-uses.json';

/** The command that writes both files again, printed when `--check` fails. */
export const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

/** Everything this program reads or writes, for a test that works on a copy. */
export const INPUT_PATHS = [
  'package.json', 'package-lock.json', '.gitleaks.toml', '.github/workflows', 'src', 'scripts', 'shim', 'test',
  CBOM_PATH, TABLE_PATH,
];

/** The CycloneDX version that introduced `cryptoProperties`. */
const SPEC_VERSION = '1.6';

const NOT_RECORDED = 'not recorded';
const NOT_CLASSIFIED = 'not classified';
const NOT_VERIFIED = 'not verified';
const NO_WAY_OUT = 'Cannot be replaced without breaking old records.';

export const ORIGINS = ['program', 'dependency', 'test', 'detection rule', 'lockfile', 'build'];
export const FAMILIES = [
  'classical signature', 'post-quantum', 'hybrid', 'symmetric', 'hash', 'key derivation', 'transport', 'random', 'other',
];
/** How long what a use protects must stay trusted, longest first. */
const LIFETIMES = ['years', 'a release', 'a session', 'a test run', NOT_VERIFIED, NOT_RECORDED];

const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'fixtures', 'vendor']);
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

function listFiles(root, top) {
  const found = [];
  const walk = (rel) => {
    const abs = path.join(root, rel);
    if (!fs.existsSync(abs)) return;
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      const child = `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) walk(child);
      } else if (entry.isFile() && /\.(ts|mts|cts|js|mjs|cjs)$/.test(entry.name) && !/\.d\.[cm]?ts$/.test(entry.name)) {
        found.push(child);
      }
    }
  };
  walk(top);
  return found.sort();
}

// ---------------------------------------------------------------------------
// What counts as a use
// ---------------------------------------------------------------------------

/** Members of the platform crypto module that are not functions doing cryptography. */
const NOT_A_USE = new Set([
  'constants', 'webcrypto', 'subtle', 'getHashes', 'getCiphers', 'getCurves', 'getFips', 'setFips', 'getCipherInfo',
  'setEngine', 'secureHeapUsed', 'default',
]);

/** operation, CycloneDX primitive, CycloneDX cryptoFunctions, family, for each function. */
const PLATFORM = {
  createHash: ['hash', 'hash', ['digest'], 'hash'],
  hash: ['hash', 'hash', ['digest'], 'hash'],
  createHmac: ['mac', 'mac', ['tag'], 'symmetric'],
  createCipheriv: ['encrypt', 'block-cipher', ['encrypt'], 'symmetric'],
  createDecipheriv: ['decrypt', 'block-cipher', ['decrypt'], 'symmetric'],
  createSign: ['sign', 'signature', ['sign'], 'classical signature'],
  createVerify: ['verify', 'signature', ['verify'], 'classical signature'],
  sign: ['sign', 'signature', ['sign'], 'classical signature'],
  verify: ['verify', 'signature', ['verify'], 'classical signature'],
  scrypt: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  scryptSync: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  pbkdf2: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  pbkdf2Sync: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  hkdf: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  hkdfSync: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  argon2: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  argon2Sync: ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  generateKeyPair: ['generate key', 'other', ['keygen'], 'classical signature'],
  generateKeyPairSync: ['generate key', 'other', ['keygen'], 'classical signature'],
  generateKey: ['generate key', 'other', ['keygen'], 'symmetric'],
  generateKeySync: ['generate key', 'other', ['keygen'], 'symmetric'],
  randomBytes: ['random', 'drbg', ['generate'], 'random'],
  randomFill: ['random', 'drbg', ['generate'], 'random'],
  randomFillSync: ['random', 'drbg', ['generate'], 'random'],
  randomInt: ['random', 'drbg', ['generate'], 'random'],
  randomUUID: ['random', 'drbg', ['generate'], 'random'],
  getRandomValues: ['random', 'drbg', ['generate'], 'random'],
  createPublicKey: ['read key', 'other', ['other'], 'other'],
  createPrivateKey: ['read key', 'other', ['other'], 'other'],
  createSecretKey: ['read key', 'other', ['other'], 'symmetric'],
  timingSafeEqual: ['compare', 'other', ['other'], 'other'],
  publicEncrypt: ['encrypt', 'pke', ['encrypt'], 'other'],
  privateDecrypt: ['decrypt', 'pke', ['decrypt'], 'other'],
  privateEncrypt: ['sign', 'pke', ['sign'], 'classical signature'],
  publicDecrypt: ['verify', 'pke', ['verify'], 'classical signature'],
  diffieHellman: ['agree key', 'key-agree', ['other'], 'other'],
  createECDH: ['agree key', 'key-agree', ['other'], 'other'],
  createDiffieHellman: ['agree key', 'key-agree', ['other'], 'other'],
  createDiffieHellmanGroup: ['agree key', 'key-agree', ['other'], 'other'],
  getDiffieHellman: ['agree key', 'key-agree', ['other'], 'other'],
  encapsulate: ['encapsulate key', 'kem', ['encapsulate'], 'other'],
  decapsulate: ['decapsulate key', 'kem', ['decapsulate'], 'other'],
  'subtle.digest': ['hash', 'hash', ['digest'], 'hash'],
  'subtle.sign': ['sign', 'signature', ['sign'], 'classical signature'],
  'subtle.verify': ['verify', 'signature', ['verify'], 'classical signature'],
  'subtle.encrypt': ['encrypt', 'other', ['encrypt'], 'symmetric'],
  'subtle.decrypt': ['decrypt', 'other', ['decrypt'], 'symmetric'],
  'subtle.deriveKey': ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  'subtle.deriveBits': ['derive key', 'kdf', ['keyderive'], 'key derivation'],
  'subtle.generateKey': ['generate key', 'other', ['keygen'], 'other'],
  'subtle.importKey': ['read key', 'other', ['other'], 'other'],
  'subtle.exportKey': ['write key', 'other', ['other'], 'other'],
  'subtle.wrapKey': ['encrypt', 'other', ['encrypt'], 'symmetric'],
  'subtle.unwrapKey': ['decrypt', 'other', ['decrypt'], 'symmetric'],
};

/** Modules of the platform that carry TLS. */
const TRANSPORT_MODULES = new Set(['https', 'tls', 'http2']);

/** Options that set a TLS version, suite or check, by a name no other option has. */
const TLS_OPTIONS = new Set([
  'rejectUnauthorized', 'minVersion', 'maxVersion', 'ciphers', 'secureProtocol', 'secureOptions', 'ecdhCurve', 'sigalgs',
  'checkServerIdentity', 'honorCipherOrder', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_EXTRA_CA_CERTS',
]);

/** Packages whose whole purpose is cryptography. */
const CRYPTO_PACKAGE =
  /^(@noble\/|@scure\/|@stablelib\/|@peculiar\/|tweetnacl|libsodium|sodium-native|sodium-plus|node-forge|jose$|jose\/|jsonwebtoken|jws$|bcrypt|argon2|crypto-js|elliptic|openpgp|hash-wasm|js-sha|sha\.js|md5$|scrypt-js|pbkdf2$|hkdf$|secp256k1|ed25519|mlkem|pqc|hash\.js|bn\.js$)/;

/** The calls of a crypto package this program can name, by the last member called. */
const PACKAGE_CALLS = {
  '@noble/ed25519': {
    verify: ['verify', 'Ed25519', 'signature', ['verify'], 'classical signature'],
    verifyAsync: ['verify', 'Ed25519', 'signature', ['verify'], 'classical signature'],
    sign: ['sign', 'Ed25519', 'signature', ['sign'], 'classical signature'],
    signAsync: ['sign', 'Ed25519', 'signature', ['sign'], 'classical signature'],
    getPublicKey: ['read key', 'Ed25519', 'signature', ['other'], 'classical signature'],
    getPublicKeyAsync: ['read key', 'Ed25519', 'signature', ['other'], 'classical signature'],
    randomPrivateKey: ['generate key', 'Ed25519', 'signature', ['keygen'], 'classical signature'],
  },
};
const NOBLE_PQ = /^(ml_dsa|ml_kem|slh_dsa)_?([0-9a-z_]+)$/;
const PQ_NAMES = /(ml[-_]?dsa|ml[-_]?kem|slh[-_]?dsa|kyber|dilithium|sphincs|falcon|hybrid|x-?wing)/i;

/** A pattern whose description names what it looks for as a key, token or password. */
const KEY_RULE = /\b(api[ -]?keys?|private keys?|secret keys?|tokens?|passwords?|credentials?|secrets?)\b/i;

const DIGESTS = {
  sha1: ['SHA-1', 160], 'sha-1': ['SHA-1', 160], sha224: ['SHA-224', 224], sha256: ['SHA-256', 256],
  'sha-256': ['SHA-256', 256], sha384: ['SHA-384', 384], 'sha-384': ['SHA-384', 384], sha512: ['SHA-512', 512],
  'sha-512': ['SHA-512', 512], md5: ['MD5', 128], 'sha3-256': ['SHA3-256', 256], 'sha3-512': ['SHA3-512', 512],
};
const digestOf = (value) => own(DIGESTS, String(value).toLowerCase()) ?? [String(value), undefined];

// ---------------------------------------------------------------------------
// Reading one file
// ---------------------------------------------------------------------------

function unwrap(node) {
  let current = node;
  while (
    current &&
    (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current) || ts.isAwaitExpression(current) ||
      (ts.isSatisfiesExpression && ts.isSatisfiesExpression(current)))
  ) {
    current = current.expression;
  }
  return current;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) || ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** The module a `require('x')` or `import('x')` expression loads, or null. */
function loadedModule(node) {
  const expr = unwrap(node);
  if (!expr || !ts.isCallExpression(expr) || expr.arguments.length < 1) return null;
  const callee = expr.expression;
  const isRequire = ts.isIdentifier(callee) && /^(require|nodeRequire|__require)$/.test(callee.text);
  const arg = expr.arguments[0];
  if ((isRequire || callee.kind === ts.SyntaxKind.ImportKeyword) && ts.isStringLiteralLike(arg)) return arg.text;
  return null;
}

function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) return node.argumentExpression.text;
  return null;
}

/** `crypto`, `transport` or `package` for a module specifier, with its name; or null. */
function moduleKind(spec) {
  const name = spec.replace(/^node:/, '');
  if (name === 'crypto') return { kind: 'crypto', module: 'crypto' };
  if (TRANSPORT_MODULES.has(name)) return { kind: 'transport', module: name };
  if (CRYPTO_PACKAGE.test(spec)) return { kind: 'package', module: spec };
  return null;
}

class FileScan {
  constructor(file, text, origin) {
    this.file = file;
    this.origin = origin;
    const kind = /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
    this.source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    /** identifier -> { kind, module } for a name bound to a whole module */
    this.modules = new Map();
    /** identifier -> { kind, module, member } for a name bound to one member */
    this.members = new Map();
    /** identifiers bound to the `subtle` object */
    this.subtles = new Set();
    /** nodes that only give a module or a member another name */
    this.declarations = new Set();
    this.declaresCrypto = false;
    this.specifiers = new Set();
    for (let round = 0; round < 6 && this.bindRound(); round++);
  }

  bindModule(nameNode, bound) {
    this.declarations.add(nameNode);
    if (this.modules.has(nameNode.text)) return false;
    this.modules.set(nameNode.text, bound);
    return true;
  }

  bindMember(nameNode, bound, member) {
    this.declarations.add(nameNode);
    if (bound.kind === 'crypto' && member === 'webcrypto') return this.bindModule(nameNode, bound);
    if (bound.kind === 'crypto' && member === 'subtle') {
      if (this.subtles.has(nameNode.text)) return false;
      this.subtles.add(nameNode.text);
      return true;
    }
    if (bound.kind === 'crypto' && NOT_A_USE.has(member)) return false;
    if (this.members.has(nameNode.text)) return false;
    this.members.set(nameNode.text, { ...bound, member });
    return true;
  }

  /** The module an expression is: a bound name, a `require`, or the global Web Crypto object. */
  moduleOf(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) {
      if (this.modules.has(expr.text)) return this.modules.get(expr.text);
      if (expr.text === 'crypto' && !this.declaresCrypto) return { kind: 'crypto', module: 'crypto' };
      return null;
    }
    const spec = loadedModule(expr);
    if (spec !== null) return moduleKind(spec);
    const member = memberName(expr);
    if (member === 'webcrypto' || member === 'default') {
      const inner = this.moduleOf(expr.expression);
      return inner && (member === 'default' || inner.kind === 'crypto') ? inner : null;
    }
    if (member === 'crypto') {
      const owner = unwrap(expr.expression);
      if (ts.isIdentifier(owner) && ['globalThis', 'global', 'self', 'window'].includes(owner.text)) return { kind: 'crypto', module: 'crypto' };
    }
    // What a bundler wraps a module in: `_interopNamespace(crypto3)`, `__toESM(require('crypto'))`.
    if (ts.isCallExpression(expr) && expr.arguments.length >= 1 && /interop|__toESM|__importStar|__importDefault/.test(expr.expression.getText(this.source))) {
      return this.moduleOf(expr.arguments[0]);
    }
    return null;
  }

  isSubtle(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) return this.subtles.has(expr.text);
    return memberName(expr) === 'subtle' && this.moduleOf(expr.expression)?.kind === 'crypto';
  }

  /** One round of following bindings; true when a new name was bound. */
  bindRound() {
    let changed = false;
    const note = (did) => {
      if (did) changed = true;
    };
    const visit = (node) => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        this.specifiers.add(spec);
        const bound = moduleKind(spec);
        const clause = node.importClause;
        if (clause?.name?.text === 'crypto' && bound?.kind !== 'crypto') this.declaresCrypto = true;
        if (bound && clause && !clause.isTypeOnly) {
          if (clause.name) note(this.bindModule(clause.name, bound));
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) note(this.bindModule(bindings.name, bound));
          else if (bindings) {
            for (const element of bindings.elements) {
              if (!element.isTypeOnly) note(this.bindMember(element.name, bound, (element.propertyName ?? element.name).text));
            }
          }
        }
      } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteralLike(node.moduleReference.expression)) {
        const spec = node.moduleReference.expression.text;
        this.specifiers.add(spec);
        const bound = moduleKind(spec);
        if (bound && !node.isTypeOnly) note(this.bindModule(node.name, bound));
        else if (node.name.text === 'crypto') this.declaresCrypto = true;
      } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
        this.specifiers.add(node.moduleSpecifier.text);
      } else if (ts.isCallExpression(node)) {
        const spec = loadedModule(node);
        if (spec !== null) this.specifiers.add(spec);
      } else if (ts.isVariableDeclaration(node) && node.initializer) {
        const value = unwrap(node.initializer);
        const bound = this.moduleOf(value);
        const self = ts.isIdentifier(node.name) && ts.isIdentifier(value) && value.text === node.name.text;
        if (ts.isIdentifier(node.name)) {
          if (bound && !self) note(this.bindModule(node.name, bound));
          else if (this.isSubtle(value) && !this.subtles.has(node.name.text)) {
            this.subtles.add(node.name.text);
            this.declarations.add(node.name);
            changed = true;
          } else if (node.name.text === 'crypto' && !bound) this.declaresCrypto = true;
        } else if (ts.isObjectBindingPattern(node.name) && (bound || this.isSubtle(value))) {
          for (const element of node.name.elements) {
            if (!ts.isIdentifier(element.name)) continue;
            const property = element.propertyName ?? element.name;
            const member = ts.isIdentifier(property) || ts.isStringLiteralLike(property) ? property.text : null;
            if (member === null) continue;
            if (bound) note(this.bindMember(element.name, bound, member));
            else note(this.bindMember(element.name, { kind: 'crypto', module: 'crypto' }, `subtle.${member}`));
          }
        }
      } else if (ts.isParameter(node) && ts.isIdentifier(node.name) && node.name.text === 'crypto') {
        this.declaresCrypto = true;
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return changed;
  }

  // -------------------------------------------------------------------------

  textOf(node) {
    return node.getText(this.source).replace(/\s+/g, ' ');
  }

  position(node) {
    const { line, character } = this.source.getLineAndCharacterOfPosition(node.getStart(this.source));
    return { line: line + 1, column: character + 1 };
  }

  /** The nearest named function, method or class around a node. */
  symbolOf(node) {
    for (let current = node.parent; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) {
        const owner = ts.isMethodDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name ? `${current.parent.name.text}.` : '';
        return owner + current.name.getText(this.source);
      }
      if (ts.isConstructorDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.constructor`;
      }
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && current.parent) {
        const holder = current.parent;
        if (ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
        if (ts.isPropertyAssignment(holder) || ts.isPropertyDeclaration(holder)) return holder.name.getText(this.source);
      }
      if (ts.isPropertyDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.${current.name.getText(this.source)}`;
      }
      if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name) && ts.isSourceFile(current.parent?.parent?.parent ?? current)) {
        return current.name.text;
      }
    }
    return '(module)';
  }

  /** A literal the code states, or the expression in backticks. */
  shown(node) {
    const expr = unwrap(node);
    if (!expr) return undefined;
    if (ts.isStringLiteralLike(expr)) return expr.text;
    if (ts.isNumericLiteral(expr)) return Number(expr.text.replace(/_/g, ''));
    if (expr.kind === ts.SyntaxKind.TrueKeyword) return true;
    if (expr.kind === ts.SyntaxKind.FalseKeyword) return false;
    const text = this.textOf(expr);
    return `\`${text.length > 60 ? `${text.slice(0, 57)}...` : text}\``;
  }

  /** The call a callee sits in, or null when the function is only mentioned. */
  callOf(node) {
    let callee = node;
    while (callee.parent && unwrap(callee.parent) !== callee.parent && unwrap(callee.parent) === unwrap(callee)) callee = callee.parent;
    const parent = callee.parent;
    if (parent && (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === callee) return parent;
    return null;
  }

  platformUse(node, fn) {
    const call = this.callOf(node);
    const args = call?.arguments ?? [];
    const known = own(PLATFORM, fn);
    const [operation, primitive, functions, family] = known ?? [NOT_CLASSIFIED, 'other', ['other'], 'other'];
    const use = { operation, primitive, functions, family, algorithm: null, parameters: {} };
    const first = args[0] && ts.isStringLiteralLike(unwrap(args[0])) ? unwrap(args[0]).text : null;
    if (/^(createHash|hash|createHmac|createSign|createVerify|hkdf|hkdfSync)$/.test(fn)) {
      if (first !== null) {
        const [name, bits] = digestOf(first);
        use.algorithm = fn === 'createHmac' ? `HMAC-${name}` : /^hkdf/.test(fn) ? `HKDF-${name}` : name;
        if (bits !== undefined) use.parameters.digestBits = bits;
        if (/^hkdf/.test(fn) && args[4]) use.parameters.keyBytes = this.shown(args[4]);
      } else if (args[0]) use.parameters.digest = this.shown(args[0]);
    } else if (/^pbkdf2/.test(fn)) {
      use.algorithm = 'PBKDF2';
      if (args[2]) use.parameters.iterations = this.shown(args[2]);
      if (args[3]) use.parameters.keyBytes = this.shown(args[3]);
      if (args[4]) use.parameters.digest = this.shown(args[4]);
    } else if (/^scrypt/.test(fn)) {
      use.algorithm = 'scrypt';
      if (args[2]) use.parameters.keyBytes = this.shown(args[2]);
      if (args[3]) use.parameters.cost = this.shown(args[3]);
    } else if (/^create(De)?cipheriv$/.test(fn)) {
      if (first !== null) {
        const match = /^([a-z0-9]+?)-?(128|192|256)?-([a-z0-9]+)$/i.exec(first);
        use.algorithm = first.toUpperCase();
        if (match?.[2]) use.parameters.keyBits = Number(match[2]);
        if (match) use.parameters.mode = match[3].toUpperCase();
      } else if (args[0]) use.parameters.cipher = this.shown(args[0]);
    } else if (/^generateKey/.test(fn)) {
      if (first !== null) use.algorithm = first;
      if (args[1]) use.parameters.options = this.shown(args[1]);
    } else if (/^random|^getRandomValues$/.test(fn)) {
      use.algorithm = "the platform's random generator";
      if (fn === 'randomUUID') use.parameters.randomBits = 122;
      else if (args[0]) use.parameters[fn === 'randomBytes' ? 'bytes' : 'argument'] = this.shown(args[0]);
    } else if (fn === 'timingSafeEqual') {
      use.algorithm = 'constant-time comparison';
    } else if (/^subtle\./.test(fn) && args[0]) {
      use.parameters.algorithm = this.shown(args[0]);
    }
    return { ...use, api: fn, provider: 'node:crypto', called: call !== null };
  }

  packageUse(node, bound, chain) {
    const call = this.callOf(node);
    const last = chain[chain.length - 1];
    const packageName = bound.module.split('/').slice(0, bound.module.startsWith('@') ? 2 : 1).join('/');
    const known = own(PACKAGE_CALLS, packageName)?.[last];
    const pq = NOBLE_PQ.exec(last);
    let use;
    if (known) {
      use = { operation: known[0], algorithm: known[1], primitive: known[2], functions: known[3], family: known[4], parameters: { curve: known[1] } };
    } else if (pq) {
      const label = { ml_dsa: 'ML-DSA', ml_kem: 'ML-KEM', slh_dsa: 'SLH-DSA' }[pq[1]];
      use = {
        operation: 'choose parameter set', algorithm: `${label}-${pq[2].replace(/_/g, '-').toUpperCase()}`,
        primitive: pq[1] === 'ml_kem' ? 'kem' : 'signature', functions: ['other'], family: 'post-quantum',
        parameters: { parameterSet: pq[2] },
      };
    } else {
      use = { operation: NOT_CLASSIFIED, algorithm: NOT_CLASSIFIED, primitive: 'other', functions: ['other'], family: 'other', parameters: {} };
    }
    return { ...use, api: `${bound.module}:${chain.join('.')}`, provider: packageName, called: call !== null };
  }

  transportUse(api, parameters, algorithm) {
    return {
      operation: 'transport', primitive: 'other', functions: ['other'], family: 'transport', protocol: true,
      algorithm: algorithm ?? 'TLS; this line sets no version and no suite',
      parameters, api, provider: 'node:tls', called: true,
    };
  }

  uses() {
    const found = [];
    const add = (node, use) => {
      const { line, column } = this.position(node);
      const call = use.called === false ? `${use.api}, mentioned and not called` : use.api;
      const { called, ...rest } = use;
      found.push({ file: this.file, line, column, origin: use.origin ?? this.origin, symbol: this.symbolOf(node), call, ...rest });
    };
    const visit = (node) => {
      const member = ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node) ? memberName(node) : null;
      if (member !== null) {
        const bound = this.moduleOf(node.expression);
        if (bound?.kind === 'crypto' && !NOT_A_USE.has(member)) add(node, this.platformUse(node, member));
        else if (this.isSubtle(node.expression)) add(node, this.platformUse(node, `subtle.${member}`));
        else if (bound?.kind === 'transport') add(node, this.transportUse(`${bound.module}.${member}`, {}));
        else if (bound?.kind === 'package' && member !== 'default') {
          // The whole chain of members, as in `ed.utils.randomPrivateKey()`.
          const chain = [member];
          let outer = node;
          while (outer.parent && memberName(outer.parent) !== null && outer.parent.expression === outer) {
            outer = outer.parent;
            chain.push(memberName(outer));
          }
          add(node, this.packageUse(outer, bound, chain));
        }
      } else if (ts.isIdentifier(node) && !this.declarations.has(node)) {
        const parent = node.parent;
        const isName =
          (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
          ((ts.isPropertyAssignment(parent) || ts.isMethodDeclaration(parent) || ts.isPropertyDeclaration(parent) ||
            ts.isPropertySignature(parent) || ts.isBindingElement(parent) || ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) ||
            ts.isFunctionDeclaration(parent) || ts.isFunctionExpression(parent) || ts.isParameter(parent) || ts.isVariableDeclaration(parent)) &&
            parent.name === node) ||
          ts.isTypeNode(parent) || ts.isQualifiedName(parent);
        if (!isName) {
          const bound = this.members.get(node.text);
          const whole = this.modules.get(node.text);
          if (bound?.kind === 'crypto') add(node, this.platformUse(node, bound.member));
          else if (bound?.kind === 'transport') add(node, this.transportUse(`${bound.module}.${bound.member}`, {}));
          else if (bound?.kind === 'package') add(node, this.packageUse(node, bound, [bound.member]));
          else if (whole && !this.isOwnerOfAccess(node) && !this.inBinding(node)) {
            // The module itself, handed on as a value this program does not follow.
            const api = `${whole.module}, passed as a value`;
            if (whole.kind === 'transport') add(node, this.transportUse(api, {}));
            else add(node, { operation: NOT_CLASSIFIED, algorithm: NOT_CLASSIFIED, primitive: 'other', functions: ['other'], family: 'other', parameters: {}, api, provider: whole.kind === 'crypto' ? 'node:crypto' : whole.module });
          } else if (node.text === 'fetch' && this.callOf(node) && this.origin !== 'test') {
            add(node, this.fetchUse(this.callOf(node)));
          }
        }
      }
      if (member === 'fetch' && this.origin !== 'test' && this.callOf(node) && ts.isIdentifier(unwrap(node.expression)) && ['globalThis', 'global', 'self', 'window'].includes(unwrap(node.expression).text)) {
        add(node, this.fetchUse(this.callOf(node)));
      }
      if ((ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) && TLS_OPTIONS.has(node.name.getText(this.source).replace(/^['"]|['"]$/g, ''))) {
        const name = node.name.getText(this.source).replace(/^['"]|['"]$/g, '');
        const value = ts.isPropertyAssignment(node) ? this.shown(node.initializer) : `\`${name}\``;
        add(node, this.transportUse(`option ${name}`, { [name]: value }, 'TLS; an option of the connection is set here'));
      }
      if (ts.isObjectLiteralExpression(node)) this.detectionRule(node, add);
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return found;
  }

  isOwnerOfAccess(node) {
    const parent = node.parent;
    return (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === node;
  }

  /** Whether a module name sits in the initializer that gives the module another name. */
  inBinding(node) {
    for (let current = node.parent; current; current = current.parent) {
      if (ts.isVariableDeclaration(current)) return current.initializer !== undefined && this.moduleOf(current.initializer) !== null;
      if (ts.isStatement(current) || isFunctionLike(current)) return false;
    }
    return false;
  }

  fetchUse(call) {
    const target = call.arguments[0] ? unwrap(call.arguments[0]) : undefined;
    const text = target && (ts.isStringLiteralLike(target) || ts.isTemplateExpression(target)) ? (ts.isStringLiteralLike(target) ? target.text : target.head.text) : null;
    const origin = text === null ? null : /^(https?:\/\/[^/]*)/.exec(text)?.[1] ?? null;
    if (origin?.startsWith('https://')) return this.transportUse('fetch', { to: origin });
    if (origin?.startsWith('http://')) return this.transportUse('fetch', { to: origin }, 'none: the address is plain HTTP');
    return this.transportUse('fetch', { to: target ? this.shown(target) : 'no argument' }, 'TLS when the address given at run time is https, none when it is http; this line sets no version and no suite');
  }

  /** A pattern with an id whose description says it looks for a key, token or password. */
  detectionRule(node, add) {
    const property = (name) => node.properties.find((p) => ts.isPropertyAssignment(p) && p.name.getText(this.source) === name);
    const id = property('id');
    const pattern = property('pattern');
    const description = property('description');
    if (!id || !pattern || !description || !ts.isStringLiteralLike(id.initializer) || !ts.isStringLiteralLike(description.initializer)) return;
    if (!KEY_RULE.test(description.initializer.text)) return;
    // The description is not copied: the words of a rule of the engine are words the engine reports.
    const from = packageOf(this.file)?.replace(/^.*node_modules\//, '');
    add(id, { ...detectionUse(id.initializer.text, 'a key, a token or a password in text, as its description in that file says'), ...(from ? { provider: from } : {}) });
  }
}

function detectionUse(id, description) {
  return {
    origin: 'detection rule', operation: 'detect', primitive: 'other', functions: ['other'], family: 'other', material: true,
    algorithm: 'none: a pattern over text', parameters: { rule: id }, api: `rule ${id}`, provider: 'none', called: true,
    protects: `nothing of this package: the rule looks for ${description.replace(/\s+/g, ' ').trim()}`,
  };
}

// ---------------------------------------------------------------------------
// Files that are not code
// ---------------------------------------------------------------------------

function lines(root, file) {
  const abs = path.join(root, file);
  return fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').split('\n') : [];
}

const fixed = (use) => ({ column: 1, symbol: '(file)', primitive: 'other', functions: ['other'], parameters: {}, ...use });

function gitleaksRules(root) {
  const file = '.gitleaks.toml';
  const found = [];
  const text = lines(root, file);
  text.forEach((line, index) => {
    const id = /^id\s*=\s*"([^"]+)"/.exec(line);
    if (!id || !text.slice(Math.max(0, index - 3), index).some((before) => /^\[\[rules\]\]/.test(before))) return;
    const description = text.slice(index, index + 4).map((next) => /^description\s*=\s*"([^"]*)"/.exec(next)?.[1]).find(Boolean);
    found.push(fixed({ file, line: index + 1, ...detectionUse(id[1], description ?? `what the rule ${id[1]} names`), call: `rule ${id[1]}`, provider: 'gitleaks, the version the workflows install' }));
  });
  return found;
}

function lockfileUses(root) {
  const file = 'package-lock.json';
  const byAlgorithm = new Map();
  lines(root, file).forEach((line, index) => {
    const match = /^\s*"integrity": "([a-z0-9]+)-/.exec(line);
    if (!match) return;
    const entry = byAlgorithm.get(match[1]) ?? { line: index + 1, count: 0 };
    entry.count += 1;
    byAlgorithm.set(match[1], entry);
  });
  return [...byAlgorithm].map(([name, { line, count }]) => {
    const [algorithm, bits] = digestOf(name);
    return fixed({
      file, line, origin: 'lockfile', operation: 'hash', primitive: 'hash', functions: ['digest'], family: 'hash', algorithm,
      parameters: { ...(bits === undefined ? {} : { digestBits: bits }), packages: count }, api: `integrity ${name}`, call: `integrity ${name}`,
      provider: 'npm, the version that installs',
      protects: `the archive of each of ${count} locked packages, which npm checks against the digest when it installs`,
      lifetime: 'a release: until the lockfile is written again',
      namedIn: `the \`${name}-\` prefix of each \`integrity\` value`,
      replace: 'npm writes the digest and its name; a lockfile written by an npm that uses another digest carries the new name, and npm reads both.',
    });
  });
}

function workflowUses(root) {
  const dir = '.github/workflows';
  const abs = path.join(root, dir);
  if (!fs.existsSync(abs)) return [];
  const found = [];
  for (const name of fs.readdirSync(abs).filter((entry) => /\.ya?ml$/.test(entry)).sort()) {
    const file = `${dir}/${name}`;
    const pins = { line: 0, count: 0 };
    lines(root, file).forEach((line, index) => {
      if (/^\s*#/.test(line)) return;
      const sum = /\b(sha(?:1|256|384|512))sum\b/.exec(line);
      if (sum) {
        const [algorithm, bits] = digestOf(sum[1]);
        found.push(fixed({
          file, line: index + 1, origin: 'build', operation: 'hash', primitive: 'hash', functions: ['digest'], family: 'hash', algorithm,
          parameters: { digestBits: bits }, api: `${sum[1]}sum`, call: `${sum[1]}sum`, provider: 'coreutils of the runner',
          protects: 'a tool the job downloads, checked against a digest written in the workflow before it runs',
          lifetime: 'a release: until the pinned version of the tool changes',
          namedIn: 'the name of the variable that holds the digest and the name of the command, both in the workflow',
          replace: 'Change the command and the digest in the same line of the workflow; nothing old is read again.',
        }));
      }
      if (/\bnpm publish\b.*--provenance\b/.test(line)) {
        found.push(fixed({
          file, line: index + 1, origin: 'build', operation: 'sign', primitive: 'signature', functions: ['sign'], family: 'other',
          algorithm: NOT_VERIFIED, parameters: { by: 'npm publish --provenance' }, api: 'npm publish --provenance', call: 'npm publish --provenance',
          provider: 'npm and the signing service it calls',
          protects: 'the statement of which workflow run built a published version of the package',
          lifetime: 'years: for as long as a published version is installed',
          namedIn: `${NOT_VERIFIED}: the attestation is made outside this repository and is not read here`,
          replaceable: NOT_VERIFIED,
          replace: 'Not in the hands of this repository: the algorithm is chosen by npm and the signing service, and a change there is taken up by the npm the workflow runs.',
        }));
      }
      if (/^\s*(-\s*)?uses:\s*\S+@[0-9a-f]{40}\b/.test(line)) {
        if (pins.count === 0) pins.line = index + 1;
        pins.count += 1;
      }
    });
    if (pins.count > 0) {
      found.push(fixed({
        file, line: pins.line, origin: 'build', operation: 'hash', primitive: 'hash', functions: ['digest'], family: 'hash',
        algorithm: 'the digest git names a commit by', parameters: { actions: pins.count, idLength: '40 hexadecimal characters' }, api: 'action named by commit id', call: 'action named by commit id',
        provider: 'git, as the action host runs it',
        protects: `the code of ${pins.count} action${pins.count === 1 ? '' : 's'} the workflow runs, each named by a 40-character commit id`,
        lifetime: 'a release: until the pin is moved',
        why: 'a commit id is 40 hexadecimal characters with no name of the digest; the action host decides what it means',
        replace: 'Not in the hands of this repository: when the action host gives commits an id of another digest, each pin is rewritten to it.',
      }));
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// The whole repository
// ---------------------------------------------------------------------------

function readJson(root, file) {
  const abs = path.join(root, file);
  return fs.existsSync(abs) ? JSON.parse(fs.readFileSync(abs, 'utf8')) : null;
}

/** The files of the packages in `dependencies` that the source loads, as repository paths. */
function dependencyFiles(root, manifest, specifiers) {
  const files = [];
  for (const name of Object.keys(manifest.dependencies ?? {}).sort()) {
    const dir = `node_modules/${name}`;
    const pkg = readJson(root, `${dir}/package.json`);
    if (!pkg) continue;
    for (const spec of [...specifiers].filter((s) => s === name || s.startsWith(`${name}/`)).sort()) {
      const sub = `.${spec.slice(name.length)}`;
      const entry = pkg.exports?.[sub === '.' && !pkg.exports?.['.'] ? '' : sub];
      const target = typeof entry === 'string' ? entry : entry?.require ?? entry?.default ?? (sub === '.' ? pkg.main : undefined);
      if (typeof target !== 'string') continue;
      const file = path.posix.join(dir, target);
      if (fs.existsSync(path.join(root, file)) && !files.includes(file)) files.push(file);
    }
  }
  return files;
}

const order = (a, b) =>
  ORIGINS.indexOf(a.origin) - ORIGINS.indexOf(b.origin) ||
  (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column);

/** The uses of the repository under `root`, without the recorded facts. */
export function scan(root = REPO_ROOT) {
  const manifest = readJson(root, 'package.json');
  const uses = [];
  const specifiers = new Set();
  const read = (file, origin) => {
    const fileScan = new FileScan(file, fs.readFileSync(path.join(root, file), 'utf8'), origin);
    uses.push(...fileScan.uses());
    return fileScan;
  };
  for (const top of ['src', 'scripts', 'shim']) {
    for (const file of listFiles(root, top)) for (const spec of read(file, 'program').specifiers) specifiers.add(spec);
  }
  for (const file of dependencyFiles(root, manifest, specifiers)) read(file, 'dependency');
  for (const file of listFiles(root, 'test')) read(file, 'test');
  uses.push(...gitleaksRules(root), ...lockfileUses(root), ...workflowUses(root));
  return uses.sort(order);
}

/** The package a file under node_modules belongs to, or null. */
function packageOf(file) {
  const match = /^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//.exec(file);
  return match ? match[1] : null;
}

/** name and locked version of each library a use is provided by, and what its files offer. */
function libraries(root, uses, manifest) {
  const lock = readJson(root, 'package-lock.json');
  const engines = manifest.engines?.node ?? 'not stated';
  const platform = `the Node.js that runs the package (package.json engines: ${engines}); not in the lockfile`;
  const found = new Map();
  const locked = (name, from) => {
    const nested = from ? `${from}/node_modules/${name}` : null;
    const dir = nested && lock?.packages?.[nested] ? nested : `node_modules/${name}`;
    return { dir, version: lock?.packages?.[dir]?.version ?? NOT_VERIFIED };
  };
  for (const use of uses) {
    const from = packageOf(use.file);
    if (use.provider === 'node:crypto' || use.provider === 'node:tls') {
      use.providerVersion = platform;
      found.set(use.provider, { name: use.provider, version: platform, offers: `${NOT_VERIFIED}: Node.js is not in the lockfile's tree, so its files cannot be read there` });
    } else if (/^(@[^/]+\/)?[a-z0-9._-]+$/.test(use.provider) && use.provider !== 'none') {
      const { dir, version } = locked(use.provider, from);
      use.providerVersion = version;
      if (!found.has(use.provider)) found.set(use.provider, { name: use.provider, version, offers: offered(root, dir) });
    } else {
      use.providerVersion = 'not in the lockfile';
    }
    if (from) {
      const name = from.replace(/^.*node_modules\//, '');
      use.inPackage = `${name}@${lock?.packages?.[from]?.version ?? NOT_VERIFIED}`;
    }
  }
  // Every locked package whose purpose is cryptography, used or not.
  for (const dir of Object.keys(lock?.packages ?? {}).sort()) {
    const name = dir.replace(/^.*node_modules\//, '');
    if (dir && CRYPTO_PACKAGE.test(name) && !found.has(name)) found.set(name, { name, version: lock.packages[dir].version, offers: offered(root, dir) });
  }
  return [...found.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
}

/** The post-quantum and hybrid names in the `exports` of a locked package's package.json. */
function offered(root, dir) {
  const pkg = readJson(root, `${dir}/package.json`);
  if (!pkg) return `${NOT_VERIFIED}: ${dir} is not installed`;
  const keys = pkg.exports && typeof pkg.exports === 'object' ? Object.keys(pkg.exports) : [];
  if (keys.length === 0) return `${NOT_VERIFIED}: its package.json lists no exports to read`;
  const names = [...new Set(keys.filter((key) => PQ_NAMES.test(key)).map((key) => key.replace(/^\.\//, '').replace(/\.js$/, '')))].sort();
  return names.length > 0
    ? `its package.json exports ${names.map((name) => `\`${name}\``).join(', ')}`
    : `no export of its package.json is named for a post-quantum or hybrid algorithm (${keys.length} read)`;
}

const DEFAULTS = {
  test: {
    protects: 'nothing outside the tests: a fixture, or a value a test compares',
    lifetime: 'a test run',
    kept: false,
    why: 'nothing made here outlives the test',
    replace: 'Changed in the same commit as the code the test checks.',
  },
  dependency: {
    protects: `${NOT_VERIFIED}: the call is in the dependency's code and what its result is used for was not read`,
    lifetime: NOT_VERIFIED,
    replaceable: NOT_VERIFIED,
    why: `${NOT_VERIFIED}`,
    replace: `${NOT_VERIFIED}: the change would be made in the dependency, and taken up here by a new locked version.`,
  },
  'detection rule': {
    lifetime: 'a release: a rule is used until the next version of the rules',
    kept: false,
    why: 'a rule produces no data; it reads the keys and tokens of others, whatever algorithm made them',
    replace: 'Nothing to replace: a rule for a new form of key or token is added beside the old ones.',
  },
};

/** The uses of the repository under `root`, each with its recorded facts. */
export function inventory(root = REPO_ROOT) {
  const uses = scan(root);
  const manifest = readJson(root, 'package.json');
  const records = readJson(root, USES_PATH) ?? {};
  const matched = new Set();
  for (const use of uses) {
    const key = `${use.symbol}/${use.api}`;
    const recorded = records[use.file]?.[key];
    if (recorded) matched.add(`${use.file} ${key}`);
    const record = { ...(DEFAULTS[use.origin] ?? {}), ...use, ...(recorded ?? {}) };
    const given = recorded !== undefined || use.origin !== 'program';
    use.key = key;
    if (use.algorithm === null) {
      use.algorithm = record.keyAlgorithm ?? 'set by the key or by a value given at run time';
    }
    use.protects = record.protects ?? NOT_RECORDED;
    use.lifetime = record.lifetime ?? NOT_RECORDED;
    use.replacement = record.replace ?? NOT_RECORDED;
    if (!given) {
      use.namedIn = NOT_RECORDED;
      use.replaceable = NOT_RECORDED;
    } else if (record.namedIn) {
      use.namedIn = /^not verified/.test(record.namedIn) ? record.namedIn : `named in ${record.namedIn}`;
      use.replaceable = record.replaceable ?? 'yes';
    } else if (record.replaceable) {
      use.namedIn = record.why ?? NOT_VERIFIED;
      use.replaceable = record.replaceable;
    } else if (use.operation === 'random') {
      use.namedIn = record.why ?? 'random bytes read the same whichever generator made them';
      use.replaceable = 'yes';
    } else if (use.operation === 'compare') {
      use.namedIn = 'a comparison produces no data';
      use.replaceable = 'yes';
    } else if (record.kept === false) {
      use.namedIn = record.why ?? 'nothing made here is read back after the process ends';
      use.replaceable = 'yes';
    } else {
      use.namedIn = record.why ?? 'the data does not name the algorithm';
      use.replaceable = 'no';
      if (!record.replace) use.replacement = NO_WAY_OUT;
    }
    if (recorded?.family) use.family = recorded.family;
    delete use.why;
    delete use.replace;
  }
  const stale = [];
  for (const [file, byKey] of Object.entries(records)) {
    if (file.startsWith('//')) continue;
    for (const key of Object.keys(byKey)) if (!matched.has(`${file} ${key}`)) stale.push(`${file} ${key}`);
  }
  return { uses, stale, libraries: libraries(root, uses, manifest), manifest };
}

const lifetimeRank = (use) => {
  const rank = LIFETIMES.findIndex((name) => use.lifetime === name || use.lifetime.startsWith(`${name}:`));
  return rank < 0 ? LIFETIMES.length : rank;
};

/** The counts and the three longest-lived uses that head both files. */
export function summarize(uses) {
  const byFamily = {};
  for (const family of FAMILIES) {
    byFamily[family] = { total: 0 };
    for (const origin of ORIGINS) byFamily[family][origin] = 0;
  }
  for (const use of uses) {
    byFamily[use.family].total += 1;
    byFamily[use.family][use.origin] += 1;
  }
  const noWayOut = uses.filter((use) => use.replaceable === 'no');
  const longest = uses
    .filter((use) => use.origin !== 'test' && use.origin !== 'detection rule')
    .map((use, index) => ({ use, index }))
    .sort((a, b) => lifetimeRank(a.use) - lifetimeRank(b.use) || a.index - b.index)
    .slice(0, 3)
    .map(({ use }) => use);
  return {
    total: uses.length,
    byFamily,
    byOrigin: Object.fromEntries(ORIGINS.map((origin) => [origin, uses.filter((use) => use.origin === origin).length])),
    noWayOut,
    notVerified: uses.filter((use) => use.replaceable === NOT_VERIFIED).length,
    longest,
  };
}

function parametersText(parameters) {
  return Object.entries(parameters).map(([name, value]) => `${name}=${value}`).join(', ');
}

const refOf = (use) => `crypto:${use.file}:${use.line}:${use.column}`;

/** The CycloneDX document for an inventory. */
export function buildCbom({ uses, libraries: libs, manifest }) {
  const rootRef = `pkg:npm/${manifest.name}@${manifest.version}`;
  const summary = summarize(uses);
  const components = uses.map((use) => {
    let cryptoProperties;
    if (use.protocol) {
      cryptoProperties = { assetType: 'protocol', protocolProperties: { type: /^none/.test(use.algorithm) ? 'other' : 'tls' } };
    } else if (use.material) {
      cryptoProperties = { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'other' } };
    } else {
      const algorithmProperties = {
        primitive: use.primitive,
        executionEnvironment: 'software-plain-ram',
        implementationPlatform: 'generic',
        cryptoFunctions: use.functions,
      };
      const size = use.parameters.keyBits ?? use.parameters.digestBits ?? use.parameters.parameterSet;
      if (size !== undefined) algorithmProperties.parameterSetIdentifier = String(size);
      if (use.parameters.curve !== undefined) algorithmProperties.curve = String(use.parameters.curve);
      if (use.parameters.mode !== undefined) {
        const mode = String(use.parameters.mode).toLowerCase();
        algorithmProperties.mode = ['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'].includes(mode) ? mode : 'other';
        if (mode === 'gcm' || mode === 'ccm') algorithmProperties.primitive = 'ae';
      }
      cryptoProperties = { assetType: 'algorithm', algorithmProperties };
    }
    const properties = [
      { name: 'arp:origin', value: use.origin },
      { name: 'arp:operation', value: use.operation },
      { name: 'arp:source', value: use.provider },
      { name: 'arp:source-version', value: use.providerVersion },
      ...(use.inPackage ? [{ name: 'arp:in-package', value: use.inPackage }] : []),
      { name: 'arp:parameters', value: parametersText(use.parameters) },
      { name: 'arp:protects', value: use.protects },
      { name: 'arp:kind', value: use.family },
      { name: 'arp:trusted-for', value: use.lifetime },
      { name: 'arp:algorithm-named-in', value: use.namedIn },
      { name: 'arp:replaceable', value: use.replaceable },
      { name: 'arp:replacement', value: use.replacement },
    ];
    return {
      type: 'cryptographic-asset',
      'bom-ref': refOf(use),
      name: use.algorithm,
      cryptoProperties,
      evidence: {
        occurrences: [{ location: use.file, line: use.line, offset: use.column, symbol: use.symbol, additionalContext: use.call }],
      },
      properties,
    };
  });
  return {
    $schema: `http://cyclonedx.org/schema/bom-${SPEC_VERSION}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': rootRef, name: manifest.name, version: manifest.version, purl: rootRef },
      properties: [
        { name: 'arp:summary:uses', value: String(summary.total) },
        ...ORIGINS.map((origin) => ({ name: `arp:summary:origin:${origin}`, value: String(summary.byOrigin[origin]) })),
        ...FAMILIES.map((family) => ({ name: `arp:summary:kind:${family}`, value: String(summary.byFamily[family].total) })),
        { name: 'arp:summary:single-algorithm-with-no-way-out', value: String(summary.noWayOut.length) },
        { name: 'arp:summary:replaceable-not-verified', value: String(summary.notVerified) },
        ...summary.longest.map((use, index) => ({ name: `arp:summary:longest-trusted:${index + 1}`, value: refOf(use) })),
        ...libs.flatMap((lib) => [
          { name: `arp:library:${lib.name}:version`, value: lib.version },
          { name: `arp:library:${lib.name}:post-quantum-or-hybrid-offered`, value: lib.offers },
        ]),
      ],
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn: components.map((component) => component['bom-ref']) }],
  };
}

function cell(text) {
  return String(text).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
}

const SECTIONS = {
  program: ['The code of this package', 'Calls in `src/`, `scripts/` and `shim/`.'],
  dependency: [
    'Code of a dependency that runs inside this package',
    'Calls in the file of a package in `dependencies` that the source loads. They are another party\'s code, listed apart: a change is made there and taken up here by a new locked version. Whether this package reaches a given call was not traced. A row with no record of its own says `not verified`.',
  ],
  test: ['Tests', 'Calls in `test/`. They protect nothing outside the tests. A `fetch` call in a test is not listed: the tests call it on loopback addresses.'],
  'detection rule': [
    'Detection rules about the keys of others',
    'Rules that look for a key, token or password in text. A rule runs no algorithm; the text a rule matches is not copied here.',
  ],
  lockfile: ['The lockfile', 'The digests npm checks when it installs, one row for each digest algorithm in `package-lock.json`.'],
  build: ['Build and release', 'What the workflows under `.github/workflows` check or sign.'],
};

/** The page for a reader, made from the same uses as the CycloneDX document. */
export function buildTable({ uses, libraries: libs, manifest }) {
  const summary = summarize(uses);
  const where = (use) => `\`${use.file}:${use.line}\``;
  const out = [
    '# Cryptography inventory',
    '',
    '<!-- Generated by scripts/generate-cbom.mjs. Do not edit: run `node scripts/generate-cbom.mjs`. -->',
    '',
    `This page lists every place this repository hashes, signs, verifies, encrypts, derives a key,`,
    'makes random values, or sends over a transport that can carry TLS. It is written by',
    '`node scripts/generate-cbom.mjs`, which reads the source, the lockfile and the workflows, and',
    '`npm test` fails when the page or the list behind it is out of date. The same list, in CycloneDX',
    'form with cryptographic properties, is `cbom.cdx.json` at the root of',
    `[the repository](${String(manifest.repository?.url ?? '').replace(/^git\+/, '').replace(/\.git$/, '')}).`,
    '',
    'The page states what the code calls. It makes no statement about the strength of an algorithm or',
    'about any standard or regulation, and no algorithm is changed by it.',
    '',
    '## Summary',
    '',
    `${summary.total} uses: ${ORIGINS.map((origin) => `${summary.byOrigin[origin]} ${origin}`).join(', ')}.`,
    '',
    `| Kind | All | ${ORIGINS.map((origin) => origin[0].toUpperCase() + origin.slice(1)).join(' | ')} |`,
    `| --- | --- | ${ORIGINS.map(() => '---').join(' | ')} |`,
    ...FAMILIES.map((family) => `| ${family} | ${summary.byFamily[family].total} | ${ORIGINS.map((origin) => summary.byFamily[family][origin]).join(' | ')} |`),
    '',
    `Uses of a single algorithm written into the code, whose data does not name it, so that it cannot be replaced without breaking old records: ${summary.noWayOut.length}${summary.noWayOut.length > 0 ? ` (${summary.noWayOut.map(where).join(', ')})` : ''}.`,
    `Uses for which that was not verified: ${summary.notVerified}.`,
    '',
    'The three uses that protect something for the longest, tests and detection rules aside:',
    '',
    ...summary.longest.map((use, index) => `${index + 1}. ${where(use)}, ${use.algorithm}: ${use.protects}. Trusted for ${use.lifetime}.`),
    '',
    '## How to read the tables',
    '',
    '- **Where**: the file and line of the use, and the function it sits in.',
    '- **Operation** and **Algorithm and parameters**: read from the call. A value in backticks is an',
    '  expression the code computes at run time. For a transport, what the line sets is stated and',
    '  nothing more: where a line sets no version and no suite, those are the defaults of the Node.js',
    '  that runs the package and of the options its caller gives.',
    '- **Provided by**: the library and its version. A package is at the version `package-lock.json`',
    '  locks. The platform is the Node.js that runs the package, which the lockfile does not pin.',
    '- **Protects**: what the result is used for.',
    `- **Kind**: one of ${FAMILIES.map((family) => `\`${family}\``).join(', ')}.`,
    '- **Trusted for**: how long what the use protects must stay trusted: a session, a release, or years.',
    '- **Replaceable**: `yes` when the data the use produces names the algorithm, so a reader of old',
    '  data can tell which algorithm made it, or when nothing the use makes is read back later. `no`',
    '  when stored or sent data depends on the algorithm and does not name it. The reason is in the',
    '  same cell.',
    '- **How it would be replaced**: one sentence. No replacement is planned or promised by it.',
    '',
    'Protects, Trusted for, Replaceable and How it would be replaced are recorded by hand in',
    '`scripts/crypto-uses.json`, one record for each function that holds a use, because they are facts',
    'about the data and not about the call. A use in the code of this package with no record shows',
    '`not recorded`, and `npm test` fails on it.',
    '',
  ];
  for (const origin of ORIGINS) {
    const rows = uses.filter((use) => use.origin === origin);
    const [title, note] = SECTIONS[origin];
    out.push(`## ${title}: ${rows.length}`, '', note, '');
    if (rows.length === 0) continue;
    out.push(
      '| Where | Operation | Algorithm and parameters | Provided by | Protects | Kind | Trusted for | Replaceable | How it would be replaced |',
      '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
    );
    for (const use of rows) {
      const parameters = parametersText(use.parameters);
      const algorithm = `${use.algorithm}${parameters ? ` (${parameters})` : ''}; ${use.call}`;
      const replaceable = use.replaceable === NOT_RECORDED ? NOT_RECORDED : use.replaceable === use.namedIn ? use.replaceable : `${use.replaceable}: ${use.namedIn}`;
      const cells = [
        `${where(use)} in \`${use.symbol}\``, use.operation, algorithm, `${use.provider}, ${use.providerVersion}`, use.protects, use.family,
        use.lifetime, replaceable, use.replacement,
      ];
      out.push(`| ${cells.map(cell).join(' | ')} |`);
    }
    out.push('');
  }
  out.push(
    '## Libraries',
    '',
    'The version is the one `package-lock.json` locks. What a library offers for post-quantum or hybrid',
    'use is read from the `exports` of the package.json of that version in `node_modules`, and nothing',
    'else: a name in that list says the file is there, not that this package calls it.',
    '',
    '| Library | Version | Post-quantum or hybrid offered |',
    '| --- | --- | --- |',
    ...libs.map((lib) => `| ${cell(lib.name)} | ${cell(lib.version)} | ${cell(lib.offers)} |`),
    '',
  );
  return out.join('\n');
}

/** The bytes of both files for the repository under `root`. */
export function generate(root = REPO_ROOT) {
  const result = inventory(root);
  return {
    ...result,
    files: {
      [CBOM_PATH]: `${JSON.stringify(buildCbom(result), null, 2)}\n`,
      [TABLE_PATH]: buildTable(result),
    },
  };
}

function main(argv) {
  const rootFlag = argv.indexOf('--root');
  const root = rootFlag >= 0 ? path.resolve(argv[rootFlag + 1] ?? '') : REPO_ROOT;
  const { uses, stale, files } = generate(root);
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(uses, null, 2)}\n`);
    return 0;
  }
  const staleRecords = () => {
    if (stale.length === 0) return false;
    process.stderr.write(
      `${USES_PATH} holds records that match no cryptographic use in the source:\n` +
        stale.map((entry) => `  ${entry}\n`).join('') +
        'Remove each, or rename it to the function that now holds the call.\n',
    );
    return true;
  };
  // Nothing is written while a record matches no use. A check first says which
  // rows differ, so that a use that is gone is named by its file and line.
  if (!argv.includes('--check') && staleRecords()) return 2;
  if (argv.includes('--check')) {
    let failed = false;
    for (const [name, expected] of Object.entries(files)) {
      const target = path.join(root, name);
      const committed = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
      if (committed === expected) continue;
      failed = true;
      process.stderr.write(`${name} is ${committed === null ? 'missing' : 'out of date'}.\n`);
    }
    if (failed) {
      let listed = new Set();
      try {
        listed = new Set(JSON.parse(fs.readFileSync(path.join(root, CBOM_PATH), 'utf8')).components.map((c) => c['bom-ref']));
      } catch {
        // A missing or unreadable file lists nothing; every use is then reported.
      }
      const current = new Set(uses.map(refOf));
      for (const use of uses) {
        if (!listed.has(refOf(use))) {
          process.stderr.write(`  not in the inventory: ${use.file}:${use.line} ${use.operation}, ${use.algorithm} (${use.call})\n`);
        }
      }
      for (const ref of listed) {
        if (!current.has(ref)) process.stderr.write(`  no longer in the source: ${String(ref).replace(/^crypto:/, '').replace(/:\d+$/, '')}\n`);
      }
      staleRecords();
      process.stderr.write(`Run: ${REGENERATE_COMMAND}\n`);
      return 1;
    }
    return staleRecords() ? 2 : 0;
  }
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
  const unrecorded = uses.filter((use) => use.protects === NOT_RECORDED || use.replacement === NOT_RECORDED || use.lifetime === NOT_RECORDED);
  process.stdout.write(`Wrote ${CBOM_PATH} and ${TABLE_PATH}: ${uses.length} cryptographic uses.\n`);
  for (const use of unrecorded) {
    process.stdout.write(`  no full record in ${USES_PATH}: "${use.file}" -> "${use.key}" (line ${use.line})\n`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
