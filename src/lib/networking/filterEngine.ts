import { analyzeCidr, parseIpv4 } from './subnetting';

export type DatasetId = 'baseline' | 'port-scans' | 'dns-beacon' | 'triage';

export type FilterMode = 'display' | 'bpf';

export interface TcpFlags {
  syn: boolean;
  ack: boolean;
  fin: boolean;
  rst: boolean;
  psh: boolean;
  urg: boolean;
}

export interface SamplePacket {
  dataset: string;
  frame: number;
  time: number;
  length: number;
  protocol: string;
  ethSrc: string;
  ethDst: string;
  ethType: string;
  vlanId: number | null;
  ipSrc: string | null;
  ipDst: string | null;
  ipProto: number | null;
  ttl: number | null;
  srcPort: number | null;
  dstPort: number | null;
  transport: string | null;
  tcpFlags: TcpFlags | null;
  icmpType: number | null;
  icmpCode: number | null;
  arpOpcode: number | null;
  arpSrcIp?: string | null;
  arpDstIp?: string | null;
  arpDuplicate?: boolean;
  dnsQuery: string | null;
  dnsQtype?: number | null;
  dnsRcode?: number | null;
  dnsIsResponse?: boolean | null;
  httpMethod: string | null;
  httpUri: string | null;
  httpAuth?: string | null;
  tlsHandshakeType: number | null;
  tlsSni?: string | null;
  info: string;
}

export interface FilterResult {
  valid: boolean;
  mode: FilterMode;
  expression: string;
  matchedFrames: number[];
  matchedPackets: SamplePacket[];
  matchCount: number;
  totalCount: number;
  error?: string;
  hint?: string;
}

export type ChallengeTier = 1 | 2 | 3;

export interface TriageChallenge {
  id: string;
  tier: ChallengeTier;
  dataset: DatasetId;
  mode: FilterMode;
  title: string;
  prompt: string;
  hint: string;
  sampleSolution: string;
  expectedCount: number;
  expectedFrames: readonly number[];
}

export class FilterSyntaxError extends Error {
  readonly hint?: string;

  constructor(message: string, hint?: string) {
    super(message);
    this.name = 'FilterSyntaxError';
    this.hint = hint;
  }
}

type PacketPredicate = (pkt: SamplePacket) => boolean;

type AstNode =
  | { kind: 'and'; left: AstNode; right: AstNode }
  | { kind: 'or'; left: AstNode; right: AstNode }
  | { kind: 'not'; child: AstNode }
  | { kind: 'pred'; test: PacketPredicate };

function evalAst(node: AstNode, pkt: SamplePacket): boolean {
  switch (node.kind) {
    case 'and':
      return evalAst(node.left, pkt) && evalAst(node.right, pkt);
    case 'or':
      return evalAst(node.left, pkt) || evalAst(node.right, pkt);
    case 'not':
      return !evalAst(node.child, pkt);
    case 'pred':
      return node.test(pkt);
  }
}

interface BoolToken {
  kind: string;
  value: string;
}

class TokenCursor<T extends BoolToken> {
  private pos = 0;
  readonly tokens: readonly T[];

  constructor(tokens: readonly T[]) {
    this.tokens = tokens;
  }

  peek(offset = 0): T | undefined {
    return this.tokens[this.pos + offset];
  }

  next(): T | undefined {
    const tok = this.tokens[this.pos];
    if (tok) this.pos += 1;
    return tok;
  }

  done(): boolean {
    return this.pos >= this.tokens.length;
  }
}

function parseBooleanExpr<T extends BoolToken>(
  cursor: TokenCursor<T>,
  parsePrimary: (c: TokenCursor<T>) => AstNode,
): AstNode {
  const parseOr = (): AstNode => {
    let left = parseAnd();
    while (cursor.peek()?.kind === 'or') {
      cursor.next();
      const right = parseAnd();
      left = { kind: 'or', left, right };
    }
    return left;
  };

  const parseAnd = (): AstNode => {
    let left = parseNot();
    while (cursor.peek()?.kind === 'and') {
      cursor.next();
      const right = parseNot();
      left = { kind: 'and', left, right };
    }
    return left;
  };

  const parseNot = (): AstNode => {
    if (cursor.peek()?.kind === 'not') {
      cursor.next();
      return { kind: 'not', child: parseNot() };
    }
    return parseParenOrAtom();
  };

  const parseParenOrAtom = (): AstNode => {
    const tok = cursor.peek();
    if (!tok) {
      throw new FilterSyntaxError(
        'Unexpected end of filter expression.',
        'Check for a trailing operator (&&, ||, and, or, !) or an empty expression.',
      );
    }
    if (tok.kind === 'lparen') {
      cursor.next();
      if (cursor.peek()?.kind === 'rparen') {
        throw new FilterSyntaxError('Empty parentheses "()" are not valid.');
      }
      const inner = parseOr();
      const close = cursor.peek();
      if (!close || close.kind !== 'rparen') {
        throw new FilterSyntaxError('Unclosed "(" — missing matching ")".');
      }
      cursor.next();
      return inner;
    }
    if (tok.kind === 'rparen') {
      throw new FilterSyntaxError('Unexpected ")" without a matching "(".');
    }
    if (tok.kind === 'and' || tok.kind === 'or') {
      throw new FilterSyntaxError(
        `Unexpected operator "${tok.value}" — expected a condition first.`,
      );
    }
    return parsePrimary(cursor);
  };

  const ast = parseOr();
  if (!cursor.done()) {
    const leftover = cursor.peek()!;
    throw new FilterSyntaxError(
      `Unexpected token "${leftover.value}" in filter expression.`,
      'Combine multiple conditions with "&&" / "and" or "||" / "or".',
    );
  }
  return ast;
}

function tcpFlagsToByte(flags: TcpFlags): number {
  let mask = 0;
  if (flags.fin) mask |= 0x01;
  if (flags.syn) mask |= 0x02;
  if (flags.rst) mask |= 0x04;
  if (flags.psh) mask |= 0x08;
  if (flags.ack) mask |= 0x10;
  if (flags.urg) mask |= 0x20;
  return mask;
}

const MAC_PATTERN = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;

function parseMac(raw: string): string {
  const normalized = raw.trim().toLowerCase();
  if (!MAC_PATTERN.test(normalized)) {
    throw new FilterSyntaxError(
      `Invalid MAC address "${raw}".`,
      'Expected 6 colon-separated hex octets (e.g., 02:00:66:00:00:66).',
    );
  }
  return normalized;
}

function parsePort(raw: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new FilterSyntaxError(`Invalid port number "${raw}".`, 'Ports must be integers 0–65535.');
  }
  const num = Number(raw);
  if (num < 0 || num > 65535) {
    throw new FilterSyntaxError(`Port ${num} out of range (0–65535).`);
  }
  return num;
}

function parseIntLiteral(raw: string, context: string): number {
  const trimmed = raw.trim();
  if (/^0x[0-9a-f]+$/i.test(trimmed)) {
    return Number.parseInt(trimmed, 16);
  }
  if (/^\d+$/.test(trimmed)) {
    return Number.parseInt(trimmed, 10);
  }
  throw new FilterSyntaxError(`Invalid numeric value "${raw}" for ${context}.`);
}

function ipInCidr(ipStr: string, cidrStr: string): boolean {
  const { networkInt, netmaskInt } = analyzeCidr(cidrStr);
  const ipInt = parseIpv4(ipStr);
  return (ipInt & netmaskInt) >>> 0 === networkInt;
}

// ---------------------------------------------------------------------------
// Display Filter (tshark -Y style)
// ---------------------------------------------------------------------------

type DisplayTokenKind =
  | 'lparen'
  | 'rparen'
  | 'lbrace'
  | 'rbrace'
  | 'comma'
  | 'in'
  | 'and'
  | 'or'
  | 'not'
  | 'op'
  | 'single_eq'
  | 'string'
  | 'word';

interface DisplayToken extends BoolToken {
  kind: DisplayTokenKind;
  value: string;
}

const DISPLAY_COMP_OPS = new Set(['==', '!=', '>=', '<=', '>', '<', 'contains', 'matches']);

function tokenizeDisplayFilter(expr: string): DisplayToken[] {
  const tokens: DisplayToken[] = [];
  let i = 0;

  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    if (ch === '(') {
      tokens.push({ kind: 'lparen', value: '(' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen', value: ')' });
      i += 1;
      continue;
    }
    if (ch === '{') {
      tokens.push({ kind: 'lbrace', value: '{' });
      i += 1;
      continue;
    }
    if (ch === '}') {
      tokens.push({ kind: 'rbrace', value: '}' });
      i += 1;
      continue;
    }
    if (ch === ',') {
      tokens.push({ kind: 'comma', value: ',' });
      i += 1;
      continue;
    }

    const two = expr.slice(i, i + 2);
    if (two === '&&') {
      tokens.push({ kind: 'and', value: '&&' });
      i += 2;
      continue;
    }
    if (two === '||') {
      tokens.push({ kind: 'or', value: '||' });
      i += 2;
      continue;
    }
    if (two === '==' || two === '!=' || two === '>=' || two === '<=') {
      tokens.push({ kind: 'op', value: two });
      i += 2;
      continue;
    }
    if (ch === '>') {
      tokens.push({ kind: 'op', value: '>' });
      i += 1;
      continue;
    }
    if (ch === '<') {
      tokens.push({ kind: 'op', value: '<' });
      i += 1;
      continue;
    }
    if (ch === '!') {
      tokens.push({ kind: 'not', value: '!' });
      i += 1;
      continue;
    }
    if (ch === '=') {
      tokens.push({ kind: 'single_eq', value: '=' });
      i += 1;
      continue;
    }
    if (ch === '&' || ch === '|') {
      tokens.push({ kind: 'word', value: ch });
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let buf = '';
      let closed = false;
      while (i < expr.length) {
        const cur = expr[i];
        if (cur === '\\' && i + 1 < expr.length) {
          buf += expr[i + 1];
          i += 2;
          continue;
        }
        if (cur === quote) {
          closed = true;
          i += 1;
          break;
        }
        buf += cur;
        i += 1;
      }
      if (!closed) {
        throw new FilterSyntaxError(`Unterminated string literal starting with ${quote}.`);
      }
      tokens.push({ kind: 'string', value: buf });
      continue;
    }

    // Word / identifier / IP / MAC / CIDR / number
    let word = '';
    while (i < expr.length && !/[\s(){},!<>=&|"']/.test(expr[i])) {
      word += expr[i];
      i += 1;
    }
    const lower = word.toLowerCase();
    if (lower === 'and') {
      tokens.push({ kind: 'and', value: word });
    } else if (lower === 'or') {
      tokens.push({ kind: 'or', value: word });
    } else if (lower === 'not') {
      tokens.push({ kind: 'not', value: word });
    } else if (lower === 'in') {
      tokens.push({ kind: 'in', value: word });
    } else if (lower === 'contains' || lower === 'matches') {
      tokens.push({ kind: 'op', value: lower });
    } else {
      tokens.push({ kind: 'word', value: word });
    }
  }

  return tokens;
}

const DISPLAY_PROTOCOL_MATCHERS: Record<string, PacketPredicate> = {
  arp: (p) => p.protocol === 'ARP' || p.ethType === '0x0806' || p.arpOpcode !== null,
  icmp: (p) => p.ipProto === 1 || p.protocol === 'ICMP' || p.icmpType !== null,
  tcp: (p) => p.transport === 'TCP' || p.ipProto === 6,
  udp: (p) => p.transport === 'UDP' || p.ipProto === 17,
  dns: (p) => p.protocol === 'DNS' || p.dnsQuery !== null,
  http: (p) => p.protocol.startsWith('HTTP') || p.httpMethod !== null || p.httpUri !== null,
  tls: (p) => p.protocol.startsWith('TLS') || p.tlsHandshakeType !== null,
  vlan: (p) => p.vlanId !== null,
  ssh: (p) => p.protocol === 'SSH',
  ntp: (p) => p.protocol === 'NTP',
  dhcp: (p) => p.protocol === 'DHCP',
  ip: (p) => p.ipSrc !== null || p.ipDst !== null || p.ethType === '0x0800',
  eth: () => true,
  'arp.duplicate-address-detected': (p) =>
    Boolean(p.arpDuplicate) || (p.arpOpcode === 2 && p.info.toLowerCase().includes('duplicate')),
  'arp.duplicate-address-frame': (p) =>
    Boolean(p.arpDuplicate) || (p.arpOpcode === 2 && p.info.toLowerCase().includes('duplicate')),
};

type FieldKind = 'ip' | 'mac' | 'int' | 'bool' | 'str';

interface DisplayFieldDef {
  kind: FieldKind;
  extract: (pkt: SamplePacket) => Array<string | number>;
}

const isTcp = (p: SamplePacket) => p.transport === 'TCP' || p.ipProto === 6;
const isUdp = (p: SamplePacket) => p.transport === 'UDP' || p.ipProto === 17;

const nonNull = <T extends string | number>(...vals: Array<T | null | undefined>): T[] =>
  vals.filter((v): v is T => v !== null && v !== undefined);

function tcpFlagField(flag: keyof TcpFlags): DisplayFieldDef {
  return {
    kind: 'bool',
    extract: (p) => (p.tcpFlags ? [p.tcpFlags[flag] ? 1 : 0] : []),
  };
}

const DISPLAY_FIELDS: Record<string, DisplayFieldDef> = {
  'ip.src': { kind: 'ip', extract: (p) => nonNull(p.ipSrc) },
  'ip.dst': { kind: 'ip', extract: (p) => nonNull(p.ipDst) },
  'ip.addr': { kind: 'ip', extract: (p) => nonNull(p.ipSrc, p.ipDst) },
  'ip.ttl': { kind: 'int', extract: (p) => nonNull(p.ttl) },
  'ip.proto': { kind: 'int', extract: (p) => nonNull(p.ipProto) },
  'eth.src': { kind: 'mac', extract: (p) => [p.ethSrc.toLowerCase()] },
  'eth.dst': { kind: 'mac', extract: (p) => [p.ethDst.toLowerCase()] },
  'eth.addr': {
    kind: 'mac',
    extract: (p) => [p.ethSrc.toLowerCase(), p.ethDst.toLowerCase()],
  },
  'eth.type': { kind: 'int', extract: (p) => [Number.parseInt(p.ethType, 16)] },
  'vlan.id': { kind: 'int', extract: (p) => nonNull(p.vlanId) },
  'tcp.port': { kind: 'int', extract: (p) => (isTcp(p) ? nonNull(p.srcPort, p.dstPort) : []) },
  'tcp.srcport': { kind: 'int', extract: (p) => (isTcp(p) ? nonNull(p.srcPort) : []) },
  'tcp.dstport': { kind: 'int', extract: (p) => (isTcp(p) ? nonNull(p.dstPort) : []) },
  'udp.port': { kind: 'int', extract: (p) => (isUdp(p) ? nonNull(p.srcPort, p.dstPort) : []) },
  'udp.srcport': { kind: 'int', extract: (p) => (isUdp(p) ? nonNull(p.srcPort) : []) },
  'udp.dstport': { kind: 'int', extract: (p) => (isUdp(p) ? nonNull(p.dstPort) : []) },
  'tcp.flags': { kind: 'int', extract: (p) => (p.tcpFlags ? [tcpFlagsToByte(p.tcpFlags)] : []) },
  'tcp.flags.syn': tcpFlagField('syn'),
  'tcp.flags.ack': tcpFlagField('ack'),
  'tcp.flags.fin': tcpFlagField('fin'),
  'tcp.flags.reset': tcpFlagField('rst'),
  'tcp.flags.push': tcpFlagField('psh'),
  'tcp.flags.urg': tcpFlagField('urg'),
  'icmp.type': { kind: 'int', extract: (p) => nonNull(p.icmpType) },
  'icmp.code': { kind: 'int', extract: (p) => nonNull(p.icmpCode) },
  'arp.opcode': { kind: 'int', extract: (p) => nonNull(p.arpOpcode) },
  'tls.handshake.type': { kind: 'int', extract: (p) => nonNull(p.tlsHandshakeType) },
  'tls.handshake.extensions_server_name': {
    kind: 'str',
    extract: (p) => (p.tlsSni ? [p.tlsSni] : []),
  },
  'frame.len': { kind: 'int', extract: (p) => [p.length] },
  'frame.number': { kind: 'int', extract: (p) => [p.frame] },
  'dns.qry.name': { kind: 'str', extract: (p) => nonNull(p.dnsQuery) },
  'dns.qry.type': { kind: 'int', extract: (p) => nonNull(p.dnsQtype) },
  'dns.flags.rcode': { kind: 'int', extract: (p) => nonNull(p.dnsRcode) },
  'dns.flags.response': {
    kind: 'bool',
    extract: (p) =>
      p.dnsIsResponse !== null && p.dnsIsResponse !== undefined ? [p.dnsIsResponse ? 1 : 0] : [],
  },
  'http.request.method': { kind: 'str', extract: (p) => nonNull(p.httpMethod) },
  'http.request.uri': { kind: 'str', extract: (p) => nonNull(p.httpUri) },
  'http.authorization': { kind: 'str', extract: (p) => (p.httpAuth ? [p.httpAuth] : []) },
};

function checkBpfLeakInDisplayMode(
  lowerWord: string,
  cursor: TokenCursor<DisplayToken>,
): never | void {
  const nextWord = cursor.peek(1)?.value ?? '';
  if (lowerWord === 'host') {
    throw new FilterSyntaxError(
      'BPF syntax "host" is not valid in Display Filter mode.',
      nextWord ? `Use "ip.addr == ${nextWord}" instead.` : 'Use "ip.addr == <ip>" instead.',
    );
  }
  if (lowerWord === 'src' || lowerWord === 'dst') {
    const target = cursor.peek(2)?.value ?? '<value>';
    if (nextWord.toLowerCase() === 'host') {
      throw new FilterSyntaxError(
        `BPF syntax "${lowerWord} host" is not valid in Display Filter mode.`,
        `Use "ip.${lowerWord} == ${target}" instead.`,
      );
    }
    if (nextWord.toLowerCase() === 'port') {
      throw new FilterSyntaxError(
        `BPF syntax "${lowerWord} port" is not valid in Display Filter mode.`,
        `Use "tcp.${lowerWord}port == ${target}" or "udp.${lowerWord}port == ${target}" instead.`,
      );
    }
  }
  if (lowerWord === 'net') {
    throw new FilterSyntaxError(
      'BPF syntax "net" is not valid in Display Filter mode.',
      nextWord ? `Use "ip.addr == ${nextWord}" instead.` : 'Use "ip.addr == <cidr>" instead.',
    );
  }
  if (lowerWord === 'port') {
    throw new FilterSyntaxError(
      'BPF syntax "port" is not valid in Display Filter mode.',
      nextWord
        ? `Use "tcp.port == ${nextWord} || udp.port == ${nextWord}" instead.`
        : 'Use "tcp.port == <port>" or "udp.port == <port>" instead.',
    );
  }
  if (lowerWord === 'ether') {
    throw new FilterSyntaxError(
      'BPF syntax "ether" is not valid in Display Filter mode.',
      'Use "eth.addr == <mac>", "eth.src == <mac>", or "eth.dst == <mac>" instead.',
    );
  }
  if (lowerWord.startsWith('tcp[')) {
    throw new FilterSyntaxError(
      `BPF byte-offset syntax "${lowerWord}" is not valid in Display Filter mode.`,
      'Use "tcp.flags.syn == 1", "tcp.flags.reset == 1", or "tcp.flags == 0x029" instead.',
    );
  }
  if ((lowerWord === 'tcp' || lowerWord === 'udp') && nextWord.toLowerCase() === 'port') {
    const portVal = cursor.peek(2)?.value ?? '<port>';
    throw new FilterSyntaxError(
      `BPF syntax "${lowerWord} port ${portVal}" is not valid in Display Filter mode.`,
      `Use "${lowerWord}.port == ${portVal}" instead.`,
    );
  }
}

function buildDisplayComparison(fieldName: string, op: string, rhsRaw: string): PacketPredicate {
  const def = DISPLAY_FIELDS[fieldName];
  if (!def) {
    throw new FilterSyntaxError(`Unknown display filter field "${fieldName}".`);
  }

  if (op === 'contains' || op === 'matches') {
    if (op === 'contains') {
      const needle = def.kind === 'mac' ? rhsRaw.toLowerCase() : rhsRaw;
      return (pkt) => {
        const vals = def.extract(pkt);
        return vals.some((v) => String(v).includes(needle));
      };
    }
    let regex: RegExp;
    try {
      regex = new RegExp(rhsRaw, 'i');
    } catch {
      throw new FilterSyntaxError(`Invalid regular expression "${rhsRaw}" for "matches".`);
    }
    return (pkt) => {
      const vals = def.extract(pkt);
      return vals.some((v) => regex.test(String(v)));
    };
  }

  if (def.kind === 'ip') {
    if (rhsRaw.includes('/')) {
      if (op !== '==' && op !== '!=') {
        throw new FilterSyntaxError(
          `Operator "${op}" cannot be used with CIDR "${rhsRaw}" on ${fieldName}.`,
          'Use "==" or "!=" with a CIDR block.',
        );
      }
      // Validate CIDR upfront
      try {
        analyzeCidr(rhsRaw);
      } catch (err) {
        throw new FilterSyntaxError(
          err instanceof Error ? err.message : `Invalid CIDR "${rhsRaw}".`,
        );
      }
      return (pkt) => {
        const vals = def.extract(pkt) as string[];
        if (vals.length === 0) return false;
        return op === '=='
          ? vals.some((ip) => ipInCidr(ip, rhsRaw))
          : vals.every((ip) => !ipInCidr(ip, rhsRaw));
      };
    }

    let targetIpInt: number;
    try {
      targetIpInt = parseIpv4(rhsRaw);
    } catch (err) {
      throw new FilterSyntaxError(
        err instanceof Error ? err.message : `Invalid IPv4 address "${rhsRaw}".`,
      );
    }

    return (pkt) => {
      const vals = def.extract(pkt) as string[];
      if (vals.length === 0) return false;
      const ints = vals.map((v) => parseIpv4(v));
      if (op === '!=') return ints.every((v) => v !== targetIpInt);
      return ints.some((v) => compareNumeric(v, op, targetIpInt));
    };
  }

  if (def.kind === 'mac') {
    const targetMac = parseMac(rhsRaw);
    if (op !== '==' && op !== '!=') {
      throw new FilterSyntaxError(`Operator "${op}" is not supported on MAC field "${fieldName}".`);
    }
    return (pkt) => {
      const vals = def.extract(pkt) as string[];
      if (vals.length === 0) return false;
      return op === '==' ? vals.some((v) => v === targetMac) : vals.every((v) => v !== targetMac);
    };
  }

  if (def.kind === 'bool') {
    const lower = rhsRaw.toLowerCase();
    let target: number;
    if (lower === '1' || lower === 'true') target = 1;
    else if (lower === '0' || lower === 'false') target = 0;
    else {
      throw new FilterSyntaxError(
        `Invalid boolean value "${rhsRaw}" for "${fieldName}".`,
        'Use 1 / 0 or true / false (e.g., tcp.flags.syn == 1).',
      );
    }
    if (op !== '==' && op !== '!=') {
      throw new FilterSyntaxError(
        `Operator "${op}" is not valid on boolean flag "${fieldName}". Use "==" or "!=".`,
      );
    }
    return (pkt) => {
      const vals = def.extract(pkt) as number[];
      if (vals.length === 0) return false;
      return op === '==' ? vals.some((v) => v === target) : vals.every((v) => v !== target);
    };
  }

  if (def.kind === 'int') {
    const target = parseIntLiteral(rhsRaw, fieldName);
    return (pkt) => {
      const vals = def.extract(pkt) as number[];
      if (vals.length === 0) return false;
      if (op === '!=') return vals.every((v) => v !== target);
      return vals.some((v) => compareNumeric(v, op, target));
    };
  }

  // String field
  if (op !== '==' && op !== '!=') {
    throw new FilterSyntaxError(
      `Operator "${op}" is not valid on string field "${fieldName}".`,
      'Use "==", "!=", "contains", or "matches".',
    );
  }
  return (pkt) => {
    const vals = def.extract(pkt) as string[];
    if (vals.length === 0) return false;
    return op === '==' ? vals.some((v) => v === rhsRaw) : vals.every((v) => v !== rhsRaw);
  };
}

function compareNumeric(lhs: number, op: string, rhs: number): boolean {
  switch (op) {
    case '==':
      return lhs === rhs;
    case '!=':
      return lhs !== rhs;
    case '>':
      return lhs > rhs;
    case '>=':
      return lhs >= rhs;
    case '<':
      return lhs < rhs;
    case '<=':
      return lhs <= rhs;
    default:
      return false;
  }
}

function parseDisplayAtom(cursor: TokenCursor<DisplayToken>): AstNode {
  const tok = cursor.peek();
  if (!tok || tok.kind !== 'word') {
    throw new FilterSyntaxError(
      `Expected a protocol or field name, got "${tok?.value ?? 'end of input'}".`,
    );
  }

  const lower = tok.value.toLowerCase();
  checkBpfLeakInDisplayMode(lower, cursor);

  if (lower === 'tcp.flags.rst') {
    throw new FilterSyntaxError(
      'Unknown display field "tcp.flags.rst".',
      'Wireshark/tshark uses "tcp.flags.reset" (not "tcp.flags.rst").',
    );
  }
  if (lower === 'tcp.flags.psh') {
    throw new FilterSyntaxError(
      'Unknown display field "tcp.flags.psh".',
      'Wireshark/tshark uses "tcp.flags.push" (not "tcp.flags.psh").',
    );
  }

  cursor.next();
  const nextTok = cursor.peek();

  if (nextTok?.kind === 'single_eq') {
    throw new FilterSyntaxError(
      `Unexpected "=" after "${tok.value}".`,
      `Use "==" for equality in Display Filter mode (e.g., ${tok.value} == ...).`,
    );
  }

  if (nextTok?.kind === 'in') {
    cursor.next();
    if (!(lower in DISPLAY_FIELDS)) {
      throw new FilterSyntaxError(
        `Unknown display filter field "${tok.value}".`,
        'Supported fields include tcp.port, udp.port, ip.addr, ip.src, ip.dst, eth.addr, frame.number, http.request.method, and more.',
      );
    }
    const openBrace = cursor.next();
    if (!openBrace || openBrace.kind !== 'lbrace') {
      throw new FilterSyntaxError(
        `Expected "{" after "${tok.value} in".`,
        `Example: ${tok.value} in {80, 443}.`,
      );
    }
    const itemPredicates: PacketPredicate[] = [];
    while (cursor.peek() && cursor.peek()!.kind !== 'rbrace') {
      if (cursor.peek()!.kind === 'comma') {
        cursor.next();
        continue;
      }
      const valTok = cursor.next()!;
      if (valTok.kind !== 'word' && valTok.kind !== 'string') {
        throw new FilterSyntaxError(
          `Expected a literal value inside "{ ... }" for "${tok.value} in", got "${valTok.value}".`,
        );
      }
      itemPredicates.push(buildDisplayComparison(lower, '==', valTok.value));
    }
    const closeBrace = cursor.next();
    if (!closeBrace || closeBrace.kind !== 'rbrace') {
      throw new FilterSyntaxError(
        `Unclosed "{" in "${tok.value} in { ... }" expression.`,
        `Close the set with "}" (e.g., ${tok.value} in {80, 443}).`,
      );
    }
    if (itemPredicates.length === 0) {
      throw new FilterSyntaxError(
        `Empty set "{}" is not valid in "${tok.value} in { ... }".`,
        `Provide at least one value (e.g., ${tok.value} in {80, 443}).`,
      );
    }
    return {
      kind: 'pred',
      test: (pkt) => itemPredicates.some((pred) => pred(pkt)),
    };
  }

  if (nextTok && nextTok.kind === 'op' && DISPLAY_COMP_OPS.has(nextTok.value)) {
    const op = nextTok.value;
    cursor.next();
    const rhsTok = cursor.next();
    if (!rhsTok || (rhsTok.kind !== 'word' && rhsTok.kind !== 'string')) {
      throw new FilterSyntaxError(`Missing value after "${tok.value} ${op}".`);
    }
    if (!(lower in DISPLAY_FIELDS)) {
      throw new FilterSyntaxError(
        `Unknown display filter field "${tok.value}".`,
        'Supported fields include ip.addr, ip.src, ip.dst, eth.addr, tcp.port, udp.port, tcp.flags.*, icmp.type, icmp.code, arp.opcode, dns.qry.name, dns.qry.type, dns.flags.rcode, dns.flags.response, http.request.*, http.authorization, tls.handshake.type, tls.handshake.extensions_server_name, vlan.id, ip.ttl, frame.len.',
      );
    }
    return { kind: 'pred', test: buildDisplayComparison(lower, op, rhsTok.value) };
  }

  // Bare protocol or field existence check (matches tshark field-presence semantics)
  if (lower in DISPLAY_PROTOCOL_MATCHERS) {
    return { kind: 'pred', test: DISPLAY_PROTOCOL_MATCHERS[lower] };
  }
  if (lower in DISPLAY_FIELDS) {
    const def = DISPLAY_FIELDS[lower];
    return {
      kind: 'pred',
      test: (pkt) => def.extract(pkt).length > 0,
    };
  }

  throw new FilterSyntaxError(
    `Unknown protocol or field "${tok.value}" in Display Filter mode.`,
    'Try a protocol (arp, icmp, tcp, udp, dns, http, tls, vlan, ssh, ntp, dhcp) or a comparison (e.g., ip.addr == 10.10.10.11).',
  );
}

// ---------------------------------------------------------------------------
// BPF Filter (tcpdump style)
// ---------------------------------------------------------------------------

type BpfTokenKind = 'lparen' | 'rparen' | 'and' | 'or' | 'not' | 'amp' | 'pipe' | 'op' | 'word';

interface BpfToken extends BoolToken {
  kind: BpfTokenKind;
  value: string;
}

function tokenizeBpfFilter(expr: string): BpfToken[] {
  const tokens: BpfToken[] = [];
  let i = 0;

  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ kind: 'lparen', value: '(' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen', value: ')' });
      i += 1;
      continue;
    }
    const two = expr.slice(i, i + 2);
    if (two === '&&') {
      tokens.push({ kind: 'and', value: '&&' });
      i += 2;
      continue;
    }
    if (two === '||') {
      tokens.push({ kind: 'or', value: '||' });
      i += 2;
      continue;
    }
    if (two === '==' || two === '!=') {
      tokens.push({ kind: 'op', value: two });
      i += 2;
      continue;
    }
    if (ch === '&') {
      tokens.push({ kind: 'amp', value: '&' });
      i += 1;
      continue;
    }
    if (ch === '|') {
      tokens.push({ kind: 'pipe', value: '|' });
      i += 1;
      continue;
    }
    if (ch === '!') {
      tokens.push({ kind: 'not', value: '!' });
      i += 1;
      continue;
    }
    if (ch === '=') {
      tokens.push({ kind: 'op', value: '==' });
      i += 1;
      continue;
    }

    let word = '';
    while (i < expr.length && !/[\s()!&|=]/.test(expr[i])) {
      word += expr[i];
      i += 1;
    }
    const lower = word.toLowerCase();
    if (lower === 'and') {
      tokens.push({ kind: 'and', value: word });
    } else if (lower === 'or') {
      tokens.push({ kind: 'or', value: word });
    } else if (lower === 'not') {
      tokens.push({ kind: 'not', value: word });
    } else {
      tokens.push({ kind: 'word', value: word });
    }
  }

  return tokens;
}

const BPF_FLAG_BITS: Record<string, number> = {
  'tcp-fin': 0x01,
  'tcp-syn': 0x02,
  'tcp-rst': 0x04,
  'tcp-push': 0x08,
  'tcp-ack': 0x10,
  'tcp-urg': 0x20,
};

function parseBpfFlagTerm(raw: string): number {
  const lower = raw.toLowerCase();
  if (lower === 'tcp-psh') {
    throw new FilterSyntaxError(
      'Unknown BPF flag "tcp-psh".',
      'libpcap/tcpdump uses "tcp-push" (not "tcp-psh").',
    );
  }
  if (lower in BPF_FLAG_BITS) {
    return BPF_FLAG_BITS[lower];
  }
  if (/^0x[0-9a-f]+$/i.test(raw) || /^\d+$/.test(raw)) {
    return parseIntLiteral(raw, 'tcp[tcpflags]');
  }
  throw new FilterSyntaxError(
    `Unknown TCP flag constant "${raw}" in tcp[tcpflags] expression.`,
    'Valid flag names: tcp-syn, tcp-ack, tcp-fin, tcp-rst, tcp-push, tcp-urg (or hex/decimal integers).',
  );
}

function parseBpfMaskExpr(cursor: TokenCursor<BpfToken>): number {
  const tok = cursor.peek();
  if (!tok) {
    throw new FilterSyntaxError('Expected flag mask in tcp[tcpflags] expression.');
  }

  if (tok.kind === 'lparen') {
    cursor.next();
    let mask = 0;
    const first = cursor.next();
    if (!first || first.kind !== 'word') {
      throw new FilterSyntaxError('Expected TCP flag name inside "(...)" mask.');
    }
    mask |= parseBpfFlagTerm(first.value);

    while (cursor.peek()?.kind === 'pipe') {
      cursor.next();
      const term = cursor.next();
      if (!term || term.kind !== 'word') {
        throw new FilterSyntaxError('Expected TCP flag name after "|".');
      }
      mask |= parseBpfFlagTerm(term.value);
    }

    const close = cursor.next();
    if (!close || close.kind !== 'rparen') {
      throw new FilterSyntaxError('Unclosed "(" in tcp[tcpflags] mask.');
    }
    return mask >>> 0;
  }

  if (tok.kind === 'word') {
    cursor.next();
    let mask = parseBpfFlagTerm(tok.value);
    while (cursor.peek()?.kind === 'pipe') {
      cursor.next();
      const term = cursor.next();
      if (!term || term.kind !== 'word') {
        throw new FilterSyntaxError('Expected TCP flag name after "|".');
      }
      mask |= parseBpfFlagTerm(term.value);
    }
    return mask >>> 0;
  }

  throw new FilterSyntaxError(`Unexpected token "${tok.value}" in tcp[tcpflags] mask.`);
}

const BPF_ICMP_CONSTANTS: Record<string, number> = {
  'icmp-echoreply': 0,
  'icmp-unreach': 3,
  'icmp-sourcequench': 4,
  'icmp-redirect': 5,
  'icmp-echo': 8,
  'icmp-routeradvert': 9,
  'icmp-routersolicit': 10,
  'icmp-timxceed': 11,
  'icmp-paramprob': 12,
  'icmp-tstamp': 13,
  'icmp-tstampreply': 14,
  'icmp-ireq': 15,
  'icmp-ireqreply': 16,
  'icmp-maskreq': 17,
  'icmp-maskreply': 18,
};

function parseBpfIcmpFieldPredicate(
  field: 'type' | 'code',
  cursor: TokenCursor<BpfToken>,
): PacketPredicate {
  const fieldLabel = field === 'type' ? 'icmp[icmptype]' : 'icmp[icmpcode]';
  const opTok = cursor.next();
  if (!opTok || opTok.kind !== 'op' || (opTok.value !== '==' && opTok.value !== '!=')) {
    throw new FilterSyntaxError(
      `Expected "=", "==", or "!=" in ${fieldLabel} comparison.`,
      `Example: ${fieldLabel} == ${field === 'type' ? 8 : 3} or ${fieldLabel} != 0.`,
    );
  }

  const rhsTok = cursor.next();
  if (!rhsTok || rhsTok.kind !== 'word') {
    throw new FilterSyntaxError(`Expected integer value after "${fieldLabel} ${opTok.value}".`);
  }

  const lowerRhs = rhsTok.value.toLowerCase();
  const target =
    field === 'type' && lowerRhs in BPF_ICMP_CONSTANTS
      ? BPF_ICMP_CONSTANTS[lowerRhs]
      : parseIntLiteral(rhsTok.value, fieldLabel);

  if (target < 0 || target > 255) {
    throw new FilterSyntaxError(`ICMP ${field} value ${target} out of range (0–255).`);
  }

  return (pkt) => {
    if (pkt.ipProto !== 1) return false;
    const actual = field === 'type' ? pkt.icmpType : pkt.icmpCode;
    if (actual === null) return false;
    return opTok.value === '==' ? actual === target : actual !== target;
  };
}

function parseBpfTcpFlagsPredicate(cursor: TokenCursor<BpfToken>): PacketPredicate {
  let bitAndMask: number | null = null;
  if (cursor.peek()?.kind === 'amp') {
    cursor.next();
    bitAndMask = parseBpfMaskExpr(cursor);
  }

  const opTok = cursor.next();
  if (!opTok || opTok.kind !== 'op' || (opTok.value !== '==' && opTok.value !== '!=')) {
    throw new FilterSyntaxError(
      'Expected "==" or "!=" in tcp[tcpflags] comparison.',
      'Example: tcp[tcpflags] & (tcp-syn|tcp-ack) != 0 or tcp[tcpflags] == (tcp-fin|tcp-push|tcp-urg).',
    );
  }

  const rhsMask = parseBpfMaskExpr(cursor);
  return (pkt) => {
    if (pkt.ipProto !== 6 || !pkt.tcpFlags) return false;
    const rawByte = tcpFlagsToByte(pkt.tcpFlags);
    const lhs = bitAndMask !== null ? (rawByte & bitAndMask) >>> 0 : rawByte;
    return opTok.value === '==' ? lhs === rhsMask : lhs !== rhsMask;
  };
}

function checkDisplayLeakInBpfMode(lowerWord: string, cursor: TokenCursor<BpfToken>): never | void {
  const peekVal = cursor.peek(2)?.value;
  if (lowerWord === 'ip.addr' || lowerWord === 'ip.src' || lowerWord === 'ip.dst') {
    const dir = lowerWord === 'ip.src' ? 'src host' : lowerWord === 'ip.dst' ? 'dst host' : 'host';
    throw new FilterSyntaxError(
      `Display filter field "${lowerWord}" is not valid in BPF mode.`,
      peekVal ? `Use "${dir} ${peekVal}" instead.` : `Use "${dir} <ip>" instead.`,
    );
  }
  if (lowerWord === 'tcp.port' || lowerWord === 'udp.port') {
    const proto = lowerWord.split('.')[0];
    throw new FilterSyntaxError(
      `Display filter field "${lowerWord}" is not valid in BPF mode.`,
      peekVal ? `Use "${proto} port ${peekVal}" instead.` : `Use "${proto} port <n>" instead.`,
    );
  }
  if (
    lowerWord === 'tcp.srcport' ||
    lowerWord === 'tcp.dstport' ||
    lowerWord === 'udp.srcport' ||
    lowerWord === 'udp.dstport'
  ) {
    const [proto, portField] = lowerWord.split('.');
    const dir = portField === 'srcport' ? 'src' : 'dst';
    throw new FilterSyntaxError(
      `Display filter field "${lowerWord}" is not valid in BPF mode.`,
      peekVal
        ? `Use "${proto} ${dir} port ${peekVal}" instead.`
        : `Use "${proto} ${dir} port <n>" instead.`,
    );
  }
  if (lowerWord === 'eth.addr' || lowerWord === 'eth.src' || lowerWord === 'eth.dst') {
    const dir = lowerWord === 'eth.src' ? 'src' : lowerWord === 'eth.dst' ? 'dst' : 'host';
    throw new FilterSyntaxError(
      `Display filter field "${lowerWord}" is not valid in BPF mode.`,
      peekVal ? `Use "ether ${dir} ${peekVal}" instead.` : `Use "ether ${dir} <mac>" instead.`,
    );
  }
  if (lowerWord.startsWith('tcp.flags')) {
    throw new FilterSyntaxError(
      `Display filter field "${lowerWord}" is not valid in BPF mode.`,
      'Use tcp[tcpflags] bitmasking (e.g., tcp[tcpflags] & tcp-syn != 0 or tcp[tcpflags] & tcp-rst != 0).',
    );
  }
  if (lowerWord.includes('.')) {
    throw new FilterSyntaxError(
      `Display filter field "${lowerWord}" is not valid in BPF mode.`,
      'BPF operates on L2–L4 header primitives (host, net, port, tcp, udp, icmp, arp, vlan, tcp[tcpflags]). Switch to Display Filter mode for application-layer fields.',
    );
  }
  const appHints: Record<string, string> = {
    dns: 'udp port 53',
    http: 'tcp port 80 (or tcp port 8080)',
    tls: 'tcp port 443 (or tcp port 8443)',
    ssh: 'tcp port 22',
    ntp: 'udp port 123',
    dhcp: 'udp port 67 or udp port 68',
  };
  if (lowerWord in appHints) {
    throw new FilterSyntaxError(
      `"${lowerWord}" is a Wireshark display-filter dissector, not a BPF capture primitive.`,
      `In BPF mode, filter by transport port instead (e.g., "${appHints[lowerWord]}"), or switch to Display Filter mode.`,
    );
  }
}

const BPF_PROTO_PREDICATES: Record<string, PacketPredicate> = {
  tcp: (p) => p.ipProto === 6,
  udp: (p) => p.ipProto === 17,
  icmp: (p) => p.ipProto === 1,
  arp: (p) => p.ethType === '0x0806' || p.protocol === 'ARP',
  ip: (p) => p.ethType === '0x0800' || p.ipSrc !== null,
  vlan: (p) => p.vlanId !== null,
};

function requireNextBpfWord(cursor: TokenCursor<BpfToken>, context: string): string {
  const tok = cursor.next();
  if (!tok || tok.kind !== 'word') {
    throw new FilterSyntaxError(`Expected value after "${context}".`);
  }
  return tok.value;
}

function makePortPredicate(
  proto: 'any' | 'tcp' | 'udp',
  dir: 'any' | 'src' | 'dst',
  port: number,
): PacketPredicate {
  return (p) => {
    if (proto === 'tcp' && p.ipProto !== 6) return false;
    if (proto === 'udp' && p.ipProto !== 17) return false;
    if (proto === 'any' && p.ipProto !== 6 && p.ipProto !== 17) return false;
    if (dir === 'src') return p.srcPort === port;
    if (dir === 'dst') return p.dstPort === port;
    return p.srcPort === port || p.dstPort === port;
  };
}

type BpfAddrProto = 'any' | 'ip' | 'arp';

function makeHostPredicate(
  dir: 'any' | 'src' | 'dst',
  ipRaw: string,
  proto: BpfAddrProto = 'any',
): PacketPredicate {
  try {
    parseIpv4(ipRaw);
  } catch (err) {
    throw new FilterSyntaxError(
      err instanceof Error ? err.message : `Invalid IPv4 address "${ipRaw}".`,
    );
  }
  return (p) => {
    const matchIp =
      proto !== 'arp' &&
      (dir === 'src'
        ? p.ipSrc === ipRaw
        : dir === 'dst'
          ? p.ipDst === ipRaw
          : p.ipSrc === ipRaw || p.ipDst === ipRaw);
    const matchArp =
      proto !== 'ip' &&
      (dir === 'src'
        ? p.arpSrcIp === ipRaw
        : dir === 'dst'
          ? p.arpDstIp === ipRaw
          : p.arpSrcIp === ipRaw || p.arpDstIp === ipRaw);
    return matchIp || matchArp;
  };
}

function makeNetPredicate(
  dir: 'any' | 'src' | 'dst',
  cidrRaw: string,
  proto: BpfAddrProto = 'any',
): PacketPredicate {
  try {
    analyzeCidr(cidrRaw);
  } catch (err) {
    throw new FilterSyntaxError(
      err instanceof Error ? err.message : `Invalid CIDR block "${cidrRaw}".`,
      'Example: net 10.10.10.0/24 or net 198.51.100.0/24.',
    );
  }
  const inBlock = (ipVal: string | null | undefined): boolean =>
    ipVal !== null && ipVal !== undefined && ipInCidr(ipVal, cidrRaw);
  return (p) => {
    const matchIp =
      proto !== 'arp' &&
      (dir === 'src'
        ? inBlock(p.ipSrc)
        : dir === 'dst'
          ? inBlock(p.ipDst)
          : inBlock(p.ipSrc) || inBlock(p.ipDst));
    const matchArp =
      proto !== 'ip' &&
      (dir === 'src'
        ? inBlock(p.arpSrcIp)
        : dir === 'dst'
          ? inBlock(p.arpDstIp)
          : inBlock(p.arpSrcIp) || inBlock(p.arpDstIp));
    return matchIp || matchArp;
  };
}

function parseBpfAtom(cursor: TokenCursor<BpfToken>): AstNode {
  const tok = cursor.peek();
  if (!tok || tok.kind !== 'word') {
    throw new FilterSyntaxError(`Expected a BPF primitive, got "${tok?.value ?? 'end of input'}".`);
  }

  const lower = tok.value.toLowerCase();
  checkDisplayLeakInBpfMode(lower, cursor);
  cursor.next();

  // tcp[tcpflags] or tcp[13]
  if (lower === 'tcp[tcpflags]' || lower === 'tcp[13]') {
    return { kind: 'pred', test: parseBpfTcpFlagsPredicate(cursor) };
  }

  // icmp[icmptype] / icmp[0] and icmp[icmpcode] / icmp[1]
  if (lower === 'icmp[icmptype]' || lower === 'icmp[0]') {
    return { kind: 'pred', test: parseBpfIcmpFieldPredicate('type', cursor) };
  }
  if (lower === 'icmp[icmpcode]' || lower === 'icmp[1]') {
    return { kind: 'pred', test: parseBpfIcmpFieldPredicate('code', cursor) };
  }

  // ether host|src|dst <mac>
  if (lower === 'ether') {
    const sub = requireNextBpfWord(cursor, 'ether').toLowerCase();
    if (sub === 'host' || sub === 'src' || sub === 'dst') {
      let maybeMac = requireNextBpfWord(cursor, `ether ${sub}`);
      if ((sub === 'src' || sub === 'dst') && maybeMac.toLowerCase() === 'host') {
        maybeMac = requireNextBpfWord(cursor, `ether ${sub} host`);
      }
      const mac = parseMac(maybeMac);
      if (sub === 'src') return { kind: 'pred', test: (p) => p.ethSrc.toLowerCase() === mac };
      if (sub === 'dst') return { kind: 'pred', test: (p) => p.ethDst.toLowerCase() === mac };
      return {
        kind: 'pred',
        test: (p) => p.ethSrc.toLowerCase() === mac || p.ethDst.toLowerCase() === mac,
      };
    }
    throw new FilterSyntaxError(
      `Unsupported ether qualifier "${sub}".`,
      'Use "ether host <mac>", "ether src <mac>", or "ether dst <mac>".',
    );
  }

  // src|dst host|net|port <val>
  if (lower === 'src' || lower === 'dst') {
    const dir = lower;
    const qualifier = requireNextBpfWord(cursor, dir).toLowerCase();
    if (qualifier === 'host') {
      return {
        kind: 'pred',
        test: makeHostPredicate(dir, requireNextBpfWord(cursor, `${dir} host`)),
      };
    }
    if (qualifier === 'net') {
      return {
        kind: 'pred',
        test: makeNetPredicate(dir, requireNextBpfWord(cursor, `${dir} net`)),
      };
    }
    if (qualifier === 'port') {
      return {
        kind: 'pred',
        test: makePortPredicate('any', dir, parsePort(requireNextBpfWord(cursor, `${dir} port`))),
      };
    }
    throw new FilterSyntaxError(
      `Unsupported qualifier "${qualifier}" after "${dir}".`,
      `Use "${dir} host <ip>", "${dir} net <cidr>", or "${dir} port <n>".`,
    );
  }

  // host <ip>, net <cidr>, port <n>
  if (lower === 'host') {
    return { kind: 'pred', test: makeHostPredicate('any', requireNextBpfWord(cursor, 'host')) };
  }
  if (lower === 'net') {
    return { kind: 'pred', test: makeNetPredicate('any', requireNextBpfWord(cursor, 'net')) };
  }
  if (lower === 'port') {
    return {
      kind: 'pred',
      test: makePortPredicate('any', 'any', parsePort(requireNextBpfWord(cursor, 'port'))),
    };
  }

  // tcp|udp [src|dst] port <n> or bare protocol keyword
  if (lower === 'tcp' || lower === 'udp') {
    const nextWord = cursor.peek()?.kind === 'word' ? cursor.peek()!.value.toLowerCase() : '';
    if (nextWord === 'port') {
      cursor.next();
      return {
        kind: 'pred',
        test: makePortPredicate(
          lower,
          'any',
          parsePort(requireNextBpfWord(cursor, `${lower} port`)),
        ),
      };
    }
    if (nextWord === 'src' || nextWord === 'dst') {
      const nextNext = cursor.peek(1)?.kind === 'word' ? cursor.peek(1)!.value.toLowerCase() : '';
      if (nextNext === 'port') {
        cursor.next();
        cursor.next();
        return {
          kind: 'pred',
          test: makePortPredicate(
            lower,
            nextWord,
            parsePort(requireNextBpfWord(cursor, `${lower} ${nextWord} port`)),
          ),
        };
      }
    }
    return { kind: 'pred', test: BPF_PROTO_PREDICATES[lower] };
  }

  if (lower === 'vlan') {
    const nextWord = cursor.peek()?.kind === 'word' ? cursor.peek()!.value : '';
    if (/^\d+$/.test(nextWord)) {
      cursor.next();
      const vlanId = parseIntLiteral(nextWord, 'vlan');
      return { kind: 'pred', test: (p) => p.vlanId === vlanId };
    }
    return { kind: 'pred', test: BPF_PROTO_PREDICATES.vlan };
  }

  if (lower === 'ip' || lower === 'arp') {
    const proto: BpfAddrProto = lower;
    const nextWord = cursor.peek()?.kind === 'word' ? cursor.peek()!.value.toLowerCase() : '';
    if (nextWord === 'host') {
      cursor.next();
      return {
        kind: 'pred',
        test: makeHostPredicate('any', requireNextBpfWord(cursor, `${proto} host`), proto),
      };
    }
    if (nextWord === 'net') {
      cursor.next();
      return {
        kind: 'pred',
        test: makeNetPredicate('any', requireNextBpfWord(cursor, `${proto} net`), proto),
      };
    }
    if (nextWord === 'src' || nextWord === 'dst') {
      const nextNext = cursor.peek(1)?.kind === 'word' ? cursor.peek(1)!.value.toLowerCase() : '';
      if (nextNext === 'host' || nextNext === 'net') {
        cursor.next();
        cursor.next();
        const target = requireNextBpfWord(cursor, `${proto} ${nextWord} ${nextNext}`);
        return {
          kind: 'pred',
          test:
            nextNext === 'host'
              ? makeHostPredicate(nextWord, target, proto)
              : makeNetPredicate(nextWord, target, proto),
        };
      }
    }
    return { kind: 'pred', test: BPF_PROTO_PREDICATES[lower] };
  }

  if (lower in BPF_PROTO_PREDICATES) {
    return { kind: 'pred', test: BPF_PROTO_PREDICATES[lower] };
  }

  throw new FilterSyntaxError(
    `Unknown BPF primitive "${tok.value}".`,
    'Supported primitives: tcp, udp, icmp, arp, ip, vlan, host <ip>, net <cidr>, port <n>, ether host <mac>, tcp[tcpflags], icmp[icmptype], icmp[icmpcode].',
  );
}

// ---------------------------------------------------------------------------
// Public Evaluation Entry Points
// ---------------------------------------------------------------------------

function runFilter(
  packets: readonly SamplePacket[],
  mode: FilterMode,
  expr: string,
  compile: (raw: string) => AstNode,
): FilterResult {
  const trimmed = expr.trim();
  if (!trimmed) {
    return {
      valid: true,
      mode,
      expression: expr,
      matchedFrames: packets.map((p) => p.frame),
      matchedPackets: [...packets],
      matchCount: packets.length,
      totalCount: packets.length,
    };
  }

  try {
    const ast = compile(trimmed);
    const matchedPackets = packets.filter((pkt) => evalAst(ast, pkt));
    return {
      valid: true,
      mode,
      expression: expr,
      matchedFrames: matchedPackets.map((p) => p.frame),
      matchedPackets,
      matchCount: matchedPackets.length,
      totalCount: packets.length,
    };
  } catch (err) {
    if (err instanceof FilterSyntaxError) {
      return {
        valid: false,
        mode,
        expression: expr,
        matchedFrames: [],
        matchedPackets: [],
        matchCount: 0,
        totalCount: packets.length,
        error: err.message,
        hint: err.hint,
      };
    }
    return {
      valid: false,
      mode,
      expression: expr,
      matchedFrames: [],
      matchedPackets: [],
      matchCount: 0,
      totalCount: packets.length,
      error: err instanceof Error ? err.message : 'Invalid filter expression.',
    };
  }
}

export function evaluateDisplayFilter(
  packets: readonly SamplePacket[],
  expr: string,
): FilterResult {
  return runFilter(packets, 'display', expr, (raw) => {
    const tokens = tokenizeDisplayFilter(raw);
    return parseBooleanExpr(new TokenCursor(tokens), parseDisplayAtom);
  });
}

export function evaluateBpfFilter(packets: readonly SamplePacket[], expr: string): FilterResult {
  return runFilter(packets, 'bpf', expr, (raw) => {
    const tokens = tokenizeBpfFilter(raw);
    return parseBooleanExpr(new TokenCursor(tokens), parseBpfAtom);
  });
}

export function evaluateFilter(
  packets: readonly SamplePacket[],
  mode: FilterMode,
  expr: string,
): FilterResult {
  return mode === 'display'
    ? evaluateDisplayFilter(packets, expr)
    : evaluateBpfFilter(packets, expr);
}

// ---------------------------------------------------------------------------
// Curated Guided Triage Challenges (verified against real PCAPs & sample JSON)
// ---------------------------------------------------------------------------

export const SANDBOX_CHALLENGES: readonly TriageChallenge[] = [
  {
    id: 'baseline-dns',
    tier: 1,
    dataset: 'baseline',
    mode: 'display',
    title: 'Tier 1: Isolate Baseline DNS Lookups',
    prompt:
      'Write a Display Filter to show only the DNS queries and responses in the normal LAN baseline.',
    hint: 'Use the bare protocol dissector keyword for DNS.',
    sampleSolution: 'dns',
    expectedCount: 10,
    expectedFrames: [5, 6, 18, 19, 20, 21, 41, 42, 69, 70],
  },
  {
    id: 'baseline-https-bpf',
    tier: 1,
    dataset: 'baseline',
    mode: 'bpf',
    title: 'Tier 1: Capture HTTPS Traffic (BPF)',
    prompt: 'Write a BPF capture filter to keep only TCP port 443 (HTTPS/TLS) packets.',
    hint: 'Combine the transport protocol with "port 443".',
    sampleSolution: 'tcp port 443',
    expectedCount: 26,
    expectedFrames: [
      22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52,
      53, 54, 55,
    ],
  },
  {
    id: 'scans-icmp-unreach',
    tier: 1,
    dataset: 'port-scans',
    mode: 'display',
    title: 'Tier 1: ICMP Port Unreachable Replies',
    prompt: 'Filter for ICMP Type 3, Code 3 (Port Unreachable) replies triggered by the UDP scan.',
    hint: 'Join icmp.type == 3 and icmp.code == 3 with &&.',
    sampleSolution: 'icmp.type == 3 && icmp.code == 3',
    expectedCount: 6,
    expectedFrames: [47, 49, 51, 53, 55, 57],
  },
  {
    id: 'scans-xmas',
    tier: 2,
    dataset: 'port-scans',
    mode: 'display',
    title: 'Tier 2: Detect Xmas Scan Probes',
    prompt: 'Isolate all TCP Xmas scan probes where FIN (0x01) + PSH (0x08) + URG (0x20) = 0x029.',
    hint: 'Compare the numeric tcp.flags bitmask against 0x029.',
    sampleSolution: 'tcp.flags == 0x029',
    expectedCount: 6,
    expectedFrames: [37, 39, 40, 42, 43, 44],
  },
  {
    id: 'scans-rst-bpf',
    tier: 2,
    dataset: 'port-scans',
    mode: 'bpf',
    title: 'Tier 2: Match TCP RST Responses (BPF)',
    prompt: 'Use BPF TCP flag bitmasking to capture all packets with the RST bit set.',
    hint: 'Use tcp[tcpflags] & tcp-rst != 0.',
    sampleSolution: 'tcp[tcpflags] & tcp-rst != 0',
    expectedCount: 18,
    expectedFrames: [2, 5, 7, 9, 12, 14, 16, 19, 21, 23, 25, 27, 29, 32, 36, 38, 41, 45],
  },
  {
    id: 'beacon-dns-tunnel',
    tier: 2,
    dataset: 'dns-beacon',
    mode: 'display',
    title: 'Tier 2: Isolate DNS Tunneling Domain',
    prompt: 'Find all DNS packets querying the suspected exfiltration domain "tunnel.example.net".',
    hint: 'Use dns.qry.name with the "contains" operator.',
    sampleSolution: 'dns.qry.name contains "tunnel.example.net"',
    expectedCount: 24,
    expectedFrames: [
      23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
      46,
    ],
  },
  {
    id: 'beacon-http-c2',
    tier: 2,
    dataset: 'dns-beacon',
    mode: 'display',
    title: 'Tier 2: Pinpoint HTTP C2 Beacons',
    prompt: 'Isolate HTTP GET requests whose URI contains "/beacon".',
    hint: 'Combine http.request.method == "GET" and http.request.uri contains "/beacon".',
    sampleSolution: 'http.request.method == "GET" && http.request.uri contains "/beacon"',
    expectedCount: 8,
    expectedFrames: [50, 56, 62, 68, 74, 80, 86, 92],
  },
  {
    id: 'triage-xmas-or-exfil',
    tier: 3,
    dataset: 'triage',
    mode: 'display',
    title: 'Tier 3: Multi-Indicator Threat Hunt',
    prompt:
      'Write a single Display Filter matching either Xmas scan packets (tcp.flags == 0x029) OR DNS exfiltration queries to "exfil.example.net".',
    hint: 'Join both conditions with || (or).',
    sampleSolution: 'tcp.flags == 0x029 || dns.qry.name contains "exfil.example.net"',
    expectedCount: 14,
    expectedFrames: [65, 67, 69, 70, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91],
  },
  {
    id: 'triage-c2-and-rogue-bpf',
    tier: 3,
    dataset: 'triage',
    mode: 'bpf',
    title: 'Tier 3: Track C2 & Rogue Host (BPF)',
    prompt:
      'Write a BPF filter capturing all traffic involving either external C2 198.51.100.77 or internal rogue host 10.10.10.66.',
    hint: 'Use two "host <ip>" clauses joined by "or".',
    sampleSolution: 'host 198.51.100.77 or host 10.10.10.66',
    expectedCount: 35,
    expectedFrames: [
      48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 92, 93, 94, 95, 96, 97,
      98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109,
    ],
  },
  {
    id: 'triage-rogue-arp',
    tier: 3,
    dataset: 'triage',
    mode: 'display',
    title: 'Tier 3: Confirm Spoofed ARP Replies',
    prompt: 'Isolate ARP replies (opcode 2) sourced from the rogue MAC address 02:00:66:00:00:66.',
    hint: 'Combine arp.opcode == 2 && eth.src == 02:00:66:00:00:66.',
    sampleSolution: 'arp.opcode == 2 && eth.src == 02:00:66:00:00:66',
    expectedCount: 2,
    expectedFrames: [44, 45],
  },
];
