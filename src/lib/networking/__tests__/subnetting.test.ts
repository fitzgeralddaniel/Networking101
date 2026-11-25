import { describe, expect, it } from 'vitest';
import {
  allocateVlsm,
  analyzeCidr,
  checkPracticeAnswer,
  formatIpv4,
  generatePracticeQuestion,
  parseIpv4,
  prefixToMask,
} from '../subnetting';

describe('IPv4 parsing and formatting', () => {
  it('round-trips valid dotted-quad IPv4 addresses', () => {
    expect(parseIpv4('0.0.0.0')).toBe(0);
    expect(parseIpv4('255.255.255.255')).toBe(0xffffffff);
    expect(parseIpv4('192.168.1.50')).toBe(0xc0a80132);
    expect(formatIpv4(0xc0a80132)).toBe('192.168.1.50');
  });

  it('rejects malformed IPv4 strings and out-of-range integers', () => {
    expect(() => parseIpv4('192.168.1')).toThrow();
    expect(() => parseIpv4('192.168.1.256')).toThrow();
    expect(() => parseIpv4('192.168.01.1')).toThrow();
    expect(() => parseIpv4('abc.def.0.1')).toThrow();
    expect(() => formatIpv4(-1)).toThrow(RangeError);
    expect(() => formatIpv4(0x100000000)).toThrow(RangeError);
  });

  it('computes subnet masks for prefixes /0 through /32', () => {
    expect(formatIpv4(prefixToMask(0))).toBe('0.0.0.0');
    expect(formatIpv4(prefixToMask(8))).toBe('255.0.0.0');
    expect(formatIpv4(prefixToMask(24))).toBe('255.255.255.0');
    expect(formatIpv4(prefixToMask(26))).toBe('255.255.255.192');
    expect(formatIpv4(prefixToMask(31))).toBe('255.255.255.254');
    expect(formatIpv4(prefixToMask(32))).toBe('255.255.255.255');
  });
});

describe('analyzeCidr', () => {
  it('analyzes standard /26 host subnet accurately', () => {
    const res = analyzeCidr('192.168.10.145/26');
    expect(res.networkAddress).toBe('192.168.10.128');
    expect(res.broadcastAddress).toBe('192.168.10.191');
    expect(res.netmask).toBe('255.255.255.192');
    expect(res.wildcardMask).toBe('0.0.0.63');
    expect(res.totalAddresses).toBe(64);
    expect(res.usableHostCount).toBe(62);
    expect(res.firstUsable).toBe('192.168.10.129');
    expect(res.lastUsable).toBe('192.168.10.190');
    expect(res.bitBoundaryIndex).toBe(26);
    expect(res.binaryOctets[3].networkBitsCount).toBe(2);
    expect(res.binaryOctets[3].hostBitsCount).toBe(6);
    expect(res.rfcClass).toBe('RFC 1918 Private');
  });

  it('handles RFC 3021 /31 point-to-point, /32 host route, and /0 full IPv4 space', () => {
    const p2p = analyzeCidr('10.0.0.2/31');
    expect(p2p.isPointToPoint).toBe(true);
    expect(p2p.totalAddresses).toBe(2);
    expect(p2p.usableHostCount).toBe(2);
    expect(p2p.firstUsable).toBe('10.0.0.2');
    expect(p2p.lastUsable).toBe('10.0.0.3');
    expect(p2p.isHostAddressNetwork).toBe(false);
    expect(p2p.isHostAddressBroadcast).toBe(false);

    const p2pPeer = analyzeCidr('10.0.0.3/31');
    expect(p2pPeer.isHostAddressNetwork).toBe(false);
    expect(p2pPeer.isHostAddressBroadcast).toBe(false);

    const host = analyzeCidr('8.8.8.8/32');
    expect(host.isHostRoute).toBe(true);
    expect(host.totalAddresses).toBe(1);
    expect(host.usableHostCount).toBe(1);
    expect(host.firstUsable).toBe('8.8.8.8');
    expect(host.lastUsable).toBe('8.8.8.8');
    expect(host.rfcClass).toBe('Public / Global Unicast');
    expect(host.isHostAddressNetwork).toBe(false);
    expect(host.isHostAddressBroadcast).toBe(false);

    expect(analyzeCidr('192.168.1.0/24').isHostAddressNetwork).toBe(true);
    expect(analyzeCidr('192.168.1.255/24').isHostAddressBroadcast).toBe(true);
    expect(analyzeCidr('192.168.1.50/24').isHostAddressNetwork).toBe(false);

    const full = analyzeCidr('0.0.0.0/0');
    expect(full.totalAddresses).toBe(4294967296);
    expect(full.usableHostCount).toBe(4294967294);
    expect(full.netmask).toBe('0.0.0.0');
    expect(full.wildcardMask).toBe('255.255.255.255');
    expect(full.rfcClass).toBe('Full IPv4 Space (/0)');
  });

  it('classifies RFC 1918, RFC 6598, RFC 3927, RFC 1122, and RFC 5737 ranges', () => {
    expect(analyzeCidr('10.1.2.3/24').rfcClass).toBe('RFC 1918 Private');
    expect(analyzeCidr('172.16.5.1/24').rfcClass).toBe('RFC 1918 Private');
    expect(analyzeCidr('100.64.10.0/24').rfcClass).toBe('RFC 6598 CGNAT');
    expect(analyzeCidr('169.254.10.20/16').rfcClass).toBe('RFC 3927 Link-Local');
    expect(analyzeCidr('127.0.0.1/8').rfcClass).toBe('RFC 1122 Loopback');
    expect(analyzeCidr('192.0.2.10/24').rfcClass).toBe('RFC 5737 TEST-NET-1');
    expect(analyzeCidr('198.51.100.10/24').rfcClass).toBe('RFC 5737 TEST-NET-2');
    expect(analyzeCidr('203.0.113.10/24').rfcClass).toBe('RFC 5737 TEST-NET-3');
  });

  it('rejects invalid CIDR inputs', () => {
    expect(() => analyzeCidr('192.168.1.0')).toThrow();
    expect(() => analyzeCidr('192.168.1.0/33')).toThrow();
    expect(() => analyzeCidr('192.168.1.0/abc')).toThrow();
  });
});

describe('allocateVlsm', () => {
  it('allocates largest-first contiguous aligned subnets without overlap', () => {
    const result = allocateVlsm('192.168.10.0/24', [
      { name: 'P2P-Link', hosts: 2 },
      { name: 'Engineering', hosts: 60 },
      { name: 'Guest', hosts: 25 },
      { name: 'Ops', hosts: 12 },
    ]);

    expect(result.fits).toBe(true);
    expect(result.allocations.map((a) => a.name)).toEqual([
      'Engineering',
      'Guest',
      'Ops',
      'P2P-Link',
    ]);
    expect(result.allocations.map((a) => a.cidr)).toEqual([
      '192.168.10.0/26',
      '192.168.10.64/27',
      '192.168.10.96/28',
      '192.168.10.112/30',
    ]);
    expect(result.totalAllocatedAddresses).toBe(64 + 32 + 16 + 4);
    expect(result.remainingAddresses).toBe(256 - 116);
  });

  it('supports RFC 3021 /31 allocation when allowRfc3021 is true', () => {
    const result = allocateVlsm(
      '10.1.0.0/29',
      [
        { name: 'Link-A', hosts: 2 },
        { name: 'Loopback', hosts: 1 },
      ],
      { allowRfc3021: true },
    );

    expect(result.fits).toBe(true);
    expect(result.allocations[0].cidr).toBe('10.1.0.0/31');
    expect(result.allocations[1].cidr).toBe('10.1.0.2/32');
  });

  it('reports fits=false and unallocated subnets when capacity is exceeded', () => {
    const result = allocateVlsm('192.168.1.0/25', [
      { name: 'A', hosts: 100 },
      { name: 'B', hosts: 30 },
    ]);

    expect(result.fits).toBe(false);
    expect(result.allocations).toHaveLength(1);
    expect(result.unallocated).toEqual([{ name: 'B', hosts: 30 }]);
    expect(result.error).toContain('Insufficient space');
  });
});

describe('subnetting practice mode', () => {
  it('generates deterministic questions and validates answers for Tiers 1-3', () => {
    for (const tier of [1, 2, 3] as const) {
      const q1 = generatePracticeQuestion(tier, 42);
      const q2 = generatePracticeQuestion(tier, 42);
      expect(q1).toEqual(q2);

      const good = checkPracticeAnswer(q1, ` ${q1.expectedAnswer} `);
      expect(good.correct).toBe(true);

      const bad = checkPracticeAnswer(q1, '0.0.0.999');
      expect(bad.correct).toBe(false);
    }
  });
});
