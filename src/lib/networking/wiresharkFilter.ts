import { analyzeCidr, parseIpv4 } from './subnetting';

export interface ViewerTcpFlags {
  syn: boolean;
  ack: boolean;
  fin: boolean;
  rst: boolean;
  psh: boolean;
  urg: boolean;
}

export interface ViewerPacket {
  frame: number;
  time: number;
  src: string;
  dst: string;
  protocol: string;
  length: number;
  info: string;
  colorGroup: string;
  ethSrc: string;
  ethDst: string;
  ethType: string | null;
  vlanId: number | null;
  ipSrc: string | null;
  ipDst: string | null;
  isIpv6: boolean;
  ttl: number | null;
  ipId: string | null;
  ipFlagsDf: boolean | null;
  ipFlagsMf: boolean | null;
  ipFragOffset: number | null;
  transport: 'TCP' | 'UDP' | null;
  srcPort: number | null;
  dstPort: number | null;
  quotedTransport?: 'TCP' | 'UDP' | null;
  quotedSrcPort?: number | null;
  quotedDstPort?: number | null;
  tcpFlags: ViewerTcpFlags | null;
  icmpType: number | null;
  icmpCode: number | null;
  arpOpcode: number | null;
  arpSrcIp: string | null;
  arpDstIp: string | null;
  arpDuplicate?: boolean;
  dnsQuery: string | null;
  dnsQtype: number | null;
  dnsRcode: number | null;
  dnsIsResponse: boolean | null;
  dhcpType: number | null;
  httpMethod: string | null;
  httpUri: string | null;
  httpCode: number | null;
  httpAuth: string | null;
  tlsHandshakeType: number | null;
  tlsSni: string | null;
  plainEnglish: string;
  layers: Array<{
    name: string;
    summary: string;
    fields: Array<{ label: string; value: string }>;
  }>;
}

export interface ViewerFilterResult {
  valid: boolean;
  matchedFrames: number[];
  error?: string;
}

type Token =
  | { type: 'ident'; value: string }
  | { type: 'string'; value: string }
  | { type: 'op'; value: string }
  | { type: 'logic'; value: '&&' | '||' | '!' }
  | { type: 'paren'; value: '(' | ')' };

function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push({ type: 'paren', value: ch });
      i += 1;
      continue;
    }
    if (input.startsWith('&&', i) || input.startsWith('||', i)) {
      tokens.push({ type: 'logic', value: input.slice(i, i + 2) as '&&' | '||' });
      i += 2;
      continue;
    }
    if (
      input.startsWith('==', i) ||
      input.startsWith('!=', i) ||
      input.startsWith('>=', i) ||
      input.startsWith('<=', i)
    ) {
      tokens.push({ type: 'op', value: input.slice(i, i + 2) });
      i += 2;
      continue;
    }
    if (ch === '>' || ch === '<') {
      tokens.push({ type: 'op', value: ch });
      i += 1;
      continue;
    }
    if (ch === '!') {
      tokens.push({ type: 'logic', value: '!' });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let val = '';
      while (i < input.length && input[i] !== quote) {
        val += input[i];
        i += 1;
      }
      if (i >= input.length) {
        throw new Error('Unterminated quoted string in filter');
      }
      i += 1;
      tokens.push({ type: 'string', value: val });
      continue;
    }
    if (/[a-zA-Z0-9_.:/-]/.test(ch)) {
      let val = '';
      while (i < input.length && /[a-zA-Z0-9_.:/-]/.test(input[i])) {
        val += input[i];
        i += 1;
      }
      const lower = val.toLowerCase();
      if (lower === 'and') {
        tokens.push({ type: 'logic', value: '&&' });
      } else if (lower === 'or') {
        tokens.push({ type: 'logic', value: '||' });
      } else if (lower === 'not') {
        tokens.push({ type: 'logic', value: '!' });
      } else if (lower === 'contains' || lower === 'eq' || lower === 'ne') {
        tokens.push({
          type: 'op',
          value: lower === 'eq' ? '==' : lower === 'ne' ? '!=' : 'contains',
        });
      } else {
        tokens.push({ type: 'ident', value: val });
      }
      continue;
    }
    throw new Error(`Unexpected character '${ch}' in filter`);
  }
  return tokens;
}

function parseNum(raw: string): number | null {
  const s = raw.trim().toLowerCase();
  if (/^0x[0-9a-f]+$/.test(s)) return Number.parseInt(s, 16);
  if (/^-?\d+$/.test(s)) return Number.parseInt(s, 10);
  return null;
}

function compareNumber(actual: number | null, op: string, targetRaw: string): boolean {
  if (actual === null) return false;
  const target = parseNum(targetRaw);
  if (target === null) {
    throw new Error(`Expected numeric value, got '${targetRaw}'`);
  }
  switch (op) {
    case '==':
      return actual === target;
    case '!=':
      return actual !== target;
    case '>':
      return actual > target;
    case '>=':
      return actual >= target;
    case '<':
      return actual < target;
    case '<=':
      return actual <= target;
    default:
      throw new Error(`Unsupported numeric operator '${op}'`);
  }
}

function compareText(actual: string | null, op: string, target: string): boolean {
  if (!actual) return false;
  const a = actual.toLowerCase();
  const b = target.toLowerCase();
  if (op === '==') return a === b;
  if (op === '!=') return a !== b;
  if (op === 'contains') return a.includes(b);
  throw new Error(`Unsupported text operator '${op}'`);
}

function compareIpValue(
  actual: string | null,
  op: string,
  target: string,
  isIpv6: boolean,
): boolean {
  if (!actual) return false;
  if (op !== 'contains' && target.includes('/') && !isIpv6) {
    const { networkInt, netmaskInt } = analyzeCidr(target);
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(actual)) return false;
    const ipInt = parseIpv4(actual);
    const inNet = (ipInt & netmaskInt) >>> 0 === networkInt;
    if (op === '==') return inNet;
    if (op === '!=') return !inNet;
    throw new Error(`Unsupported CIDR operator '${op}'`);
  }
  return compareText(actual, op, target);
}

function evalMulti<T>(vals: T[], op: string, matchFn: (v: T, testOp: string) => boolean): boolean {
  if (vals.length === 0) return false;
  if (op === '!=') {
    return vals.every((v) => !matchFn(v, '=='));
  }
  return vals.some((v) => matchFn(v, op));
}

function getTransportPorts(
  p: ViewerPacket,
  proto: 'TCP' | 'UDP',
): { src: number[]; dst: number[]; both: number[] } {
  const src: number[] = [];
  const dst: number[] = [];
  if (p.transport === proto) {
    if (p.srcPort !== null) src.push(p.srcPort);
    if (p.dstPort !== null) dst.push(p.dstPort);
  }
  if (p.quotedTransport === proto) {
    if (p.quotedSrcPort !== undefined && p.quotedSrcPort !== null) src.push(p.quotedSrcPort);
    if (p.quotedDstPort !== undefined && p.quotedDstPort !== null) dst.push(p.quotedDstPort);
  }
  return { src, dst, both: [...src, ...dst] };
}

function isArpDuplicate(p: ViewerPacket): boolean {
  return (
    Boolean(p.arpDuplicate) || (p.arpOpcode === 2 && p.info.toLowerCase().includes('duplicate'))
  );
}

function evalFieldPresence(field: string, p: ViewerPacket): boolean {
  const f = field.toLowerCase();
  const proto = p.protocol.toUpperCase();
  switch (f) {
    case 'frame.number':
      return true;
    case 'arp':
      return p.arpOpcode !== null || proto.includes('ARP');
    case 'dns':
      return p.dnsQuery !== null || proto.includes('DNS');
    case 'dns.flags.response':
      return p.dnsIsResponse !== null;
    case 'http':
      return p.httpMethod !== null || p.httpCode !== null || proto.includes('HTTP');
    case 'http.request':
      return p.httpMethod !== null;
    case 'http.authorization':
      return Boolean(p.httpAuth);
    case 'tls':
    case 'ssl':
      return p.tlsHandshakeType !== null || proto.includes('TLS');
    case 'tls.handshake.type':
      return p.tlsHandshakeType !== null;
    case 'tls.handshake.extensions_server_name':
      return p.tlsSni !== null;
    case 'dhcp':
    case 'bootp':
      return p.dhcpType !== null || proto.includes('DHCP') || proto.includes('BOOTP');
    case 'ssh':
      return proto.includes('SSH');
    case 'ntp':
      return proto.includes('NTP');
    case 'icmp':
      return p.icmpType !== null || proto === 'ICMP';
    case 'icmpv6':
      return proto.includes('ICMPV6');
    case 'tcp':
      return p.transport === 'TCP' || p.quotedTransport === 'TCP';
    case 'udp':
      return p.transport === 'UDP' || p.quotedTransport === 'UDP';
    case 'ip':
      return p.ipSrc !== null && !p.isIpv6;
    case 'ipv6':
      return p.isIpv6;
    case 'vlan':
    case 'vlan.id':
      return p.vlanId !== null;
    case 'arp.duplicate-address-detected':
    case 'arp.duplicate-address-frame':
      return isArpDuplicate(p);
    default:
      throw new Error(`Unknown filter field or protocol '${field}'`);
  }
}

function evalComparison(field: string, op: string, val: string, p: ViewerPacket): boolean {
  const f = field.toLowerCase();
  switch (f) {
    case 'ip.addr': {
      if (op !== 'contains' && val.includes('/')) analyzeCidr(val);
      if (p.isIpv6) return false;
      const ips = [p.ipSrc, p.ipDst].filter((v): v is string => v !== null);
      return evalMulti(ips, op, (v, testOp) => compareIpValue(v, testOp, val, false));
    }
    case 'ip.src': {
      if (op !== 'contains' && val.includes('/')) analyzeCidr(val);
      if (p.isIpv6) return false;
      return compareIpValue(p.ipSrc, op, val, false);
    }
    case 'ip.dst': {
      if (op !== 'contains' && val.includes('/')) analyzeCidr(val);
      if (p.isIpv6) return false;
      return compareIpValue(p.ipDst, op, val, false);
    }
    case 'ipv6.addr': {
      if (!p.isIpv6) return false;
      const ips = [p.ipSrc, p.ipDst].filter((v): v is string => v !== null);
      return evalMulti(ips, op, (v, testOp) => compareIpValue(v, testOp, val, true));
    }
    case 'ipv6.src':
      if (!p.isIpv6) return false;
      return compareIpValue(p.ipSrc, op, val, true);
    case 'ipv6.dst':
      if (!p.isIpv6) return false;
      return compareIpValue(p.ipDst, op, val, true);
    case 'ip.ttl':
    case 'ipv6.hlim':
      return compareNumber(p.ttl, op, val);
    case 'ip.id': {
      const actualId = p.ipId ? parseNum(p.ipId) : null;
      return compareNumber(actualId, op, val);
    }
    case 'ip.flags.df':
      return compareNumber(p.ipFlagsDf === null ? null : p.ipFlagsDf ? 1 : 0, op, val);
    case 'ip.flags.mf':
      return compareNumber(p.ipFlagsMf === null ? null : p.ipFlagsMf ? 1 : 0, op, val);
    case 'ip.frag_offset':
      return compareNumber(p.ipFragOffset, op, val);
    case 'eth.addr': {
      const macs = [p.ethSrc, p.ethDst].filter((v): v is string => Boolean(v));
      return evalMulti(macs, op, (v, testOp) => compareText(v, testOp, val));
    }
    case 'eth.src':
      return compareText(p.ethSrc, op, val);
    case 'eth.dst':
      return compareText(p.ethDst, op, val);
    case 'eth.type':
      return compareNumber(p.ethType ? parseNum(p.ethType) : null, op, val);
    case 'vlan.id':
      return compareNumber(p.vlanId, op, val);
    case 'tcp.port':
      return evalMulti(getTransportPorts(p, 'TCP').both, op, (v, testOp) =>
        compareNumber(v, testOp, val),
      );
    case 'tcp.srcport':
      return evalMulti(getTransportPorts(p, 'TCP').src, op, (v, testOp) =>
        compareNumber(v, testOp, val),
      );
    case 'tcp.dstport':
      return evalMulti(getTransportPorts(p, 'TCP').dst, op, (v, testOp) =>
        compareNumber(v, testOp, val),
      );
    case 'udp.port':
      return evalMulti(getTransportPorts(p, 'UDP').both, op, (v, testOp) =>
        compareNumber(v, testOp, val),
      );
    case 'udp.srcport':
      return evalMulti(getTransportPorts(p, 'UDP').src, op, (v, testOp) =>
        compareNumber(v, testOp, val),
      );
    case 'udp.dstport':
      return evalMulti(getTransportPorts(p, 'UDP').dst, op, (v, testOp) =>
        compareNumber(v, testOp, val),
      );
    case 'tcp.flags.syn':
      return compareNumber(p.tcpFlags ? (p.tcpFlags.syn ? 1 : 0) : null, op, val);
    case 'tcp.flags.ack':
      return compareNumber(p.tcpFlags ? (p.tcpFlags.ack ? 1 : 0) : null, op, val);
    case 'tcp.flags.fin':
      return compareNumber(p.tcpFlags ? (p.tcpFlags.fin ? 1 : 0) : null, op, val);
    case 'tcp.flags.reset':
      return compareNumber(p.tcpFlags ? (p.tcpFlags.rst ? 1 : 0) : null, op, val);
    case 'tcp.flags.push':
      return compareNumber(p.tcpFlags ? (p.tcpFlags.psh ? 1 : 0) : null, op, val);
    case 'tcp.flags.urg':
      return compareNumber(p.tcpFlags ? (p.tcpFlags.urg ? 1 : 0) : null, op, val);
    case 'tcp.flags': {
      if (!p.tcpFlags) return false;
      const mask =
        (p.tcpFlags.fin ? 0x01 : 0) |
        (p.tcpFlags.syn ? 0x02 : 0) |
        (p.tcpFlags.rst ? 0x04 : 0) |
        (p.tcpFlags.psh ? 0x08 : 0) |
        (p.tcpFlags.ack ? 0x10 : 0) |
        (p.tcpFlags.urg ? 0x20 : 0);
      return compareNumber(mask, op, val);
    }
    case 'icmp.type':
      return compareNumber(p.icmpType, op, val);
    case 'icmp.code':
      return compareNumber(p.icmpCode, op, val);
    case 'arp.opcode':
      return compareNumber(p.arpOpcode, op, val);
    case 'arp.duplicate-address-detected':
    case 'arp.duplicate-address-frame':
      return isArpDuplicate(p) ? compareNumber(1, op, val) : false;
    case 'dns.qry.name':
      return compareText(p.dnsQuery, op, val);
    case 'dns.qry.type':
      return compareNumber(p.dnsQtype, op, val);
    case 'dns.flags.rcode':
      return compareNumber(p.dnsRcode, op, val);
    case 'dns.flags.response':
      return compareNumber(p.dnsIsResponse === null ? null : p.dnsIsResponse ? 1 : 0, op, val);
    case 'http.request.method':
      return compareText(p.httpMethod, op, val);
    case 'http.request.uri':
      return compareText(p.httpUri, op, val);
    case 'http.authorization':
      return compareText(p.httpAuth, op, val);
    case 'tls.handshake.type':
      return compareNumber(p.tlsHandshakeType, op, val);
    case 'tls.handshake.extensions_server_name':
      return compareText(p.tlsSni, op, val);
    case 'frame.number':
      return compareNumber(p.frame, op, val);
    case 'frame.len':
      return compareNumber(p.length, op, val);
    default:
      throw new Error(`Unsupported filter field '${field}'`);
  }
}

export function evaluateViewerFilter(
  expression: string,
  packets: ViewerPacket[],
): ViewerFilterResult {
  const trimmed = expression.trim();
  if (!trimmed) {
    return { valid: true, matchedFrames: packets.map((p) => p.frame) };
  }

  try {
    const tokens = tokenize(trimmed);
    let pos = 0;

    const compileExpr = (): ((p: ViewerPacket) => boolean) => compileOr();

    const compileOr = (): ((p: ViewerPacket) => boolean) => {
      let left = compileAnd();
      while (pos < tokens.length && tokens[pos].type === 'logic' && tokens[pos].value === '||') {
        pos += 1;
        const right = compileAnd();
        const prev = left;
        left = (p) => prev(p) || right(p);
      }
      return left;
    };

    const compileAnd = (): ((p: ViewerPacket) => boolean) => {
      let left = compileUnary();
      while (pos < tokens.length && tokens[pos].type === 'logic' && tokens[pos].value === '&&') {
        pos += 1;
        const right = compileUnary();
        const prev = left;
        left = (p) => prev(p) && right(p);
      }
      return left;
    };

    const compileUnary = (): ((p: ViewerPacket) => boolean) => {
      if (pos < tokens.length && tokens[pos].type === 'logic' && tokens[pos].value === '!') {
        pos += 1;
        const inner = compileUnary();
        return (p) => !inner(p);
      }
      return compilePrimary();
    };

    const compilePrimary = (): ((p: ViewerPacket) => boolean) => {
      const tok = tokens[pos];
      if (!tok) throw new Error('Unexpected end of filter expression');
      if (tok.type === 'paren' && tok.value === '(') {
        pos += 1;
        const inner = compileExpr();
        if (tokens[pos]?.type !== 'paren' || tokens[pos].value !== ')') {
          throw new Error('Missing closing parenthesis ")"');
        }
        pos += 1;
        return inner;
      }
      if (tok.type !== 'ident') {
        throw new Error(`Expected field or protocol name near '${tok.value}'`);
      }
      pos += 1;
      const next = tokens[pos];
      if (next && next.type === 'op') {
        pos += 1;
        const valTok = tokens[pos];
        if (!valTok || (valTok.type !== 'ident' && valTok.type !== 'string')) {
          throw new Error(`Expected value after '${tok.value} ${next.value}'`);
        }
        pos += 1;
        return (p) => evalComparison(tok.value, next.value, valTok.value, p);
      }
      return (p) => evalFieldPresence(tok.value, p);
    };

    const fn = compileExpr();
    if (pos < tokens.length) {
      throw new Error(`Unexpected token '${tokens[pos].value}'`);
    }
    // Validate on empty dummy pass if packets is empty? Only validate syntax when packets exist
    const matchedFrames = packets.filter((p) => fn(p)).map((p) => p.frame);
    return { valid: true, matchedFrames };
  } catch (err) {
    return {
      valid: false,
      matchedFrames: packets.map((p) => p.frame),
      error: err instanceof Error ? err.message : 'Invalid display filter',
    };
  }
}
