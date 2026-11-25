import { describe, expect, it } from 'vitest';
import {
  ENCAPSULATION_STACK,
  PROTOCOL_SPECS,
  TCP_CONTROL_FLAGS,
  decodeTcpControlFlags,
  encodeIpv4FlagsAndOffset,
  encodeTcpControlFlags,
  extractFieldBits,
  type ProtocolId,
} from '../packetSpecs';

describe('packetSpecs header definitions', () => {
  const protocolIds: ProtocolId[] = [
    'ethernet',
    'ethernet_8021q',
    'arp',
    'ipv4',
    'tcp',
    'udp',
    'icmpv4',
  ];

  it.each(protocolIds)(
    'models contiguous non-overlapping bit offsets matching headerBytes for %s',
    (id) => {
      const spec = PROTOCOL_SPECS[id];
      expect(spec.sampleBytes).toHaveLength(spec.headerBytes);

      let cursorBits = 0;
      for (const field of spec.fields) {
        expect(field.bitOffset).toBe(cursorBits);
        expect(field.byteOffset).toBe(Math.floor(cursorBits / 8));
        expect(field.bitWidth).toBeGreaterThan(0);
        expect(field.rfc.length).toBeGreaterThan(0);
        cursorBits += field.bitWidth;
      }

      expect(cursorBits).toBe(spec.headerBytes * 8);
    },
  );

  it('models exact byte lengths for all required protocols', () => {
    expect(PROTOCOL_SPECS.ethernet.headerBytes).toBe(14);
    expect(PROTOCOL_SPECS.ethernet_8021q.headerBytes).toBe(18);
    expect(PROTOCOL_SPECS.arp.headerBytes).toBe(28);
    expect(PROTOCOL_SPECS.ipv4.headerBytes).toBe(20);
    expect(PROTOCOL_SPECS.tcp.headerBytes).toBe(20);
    expect(PROTOCOL_SPECS.udp.headerBytes).toBe(8);
    expect(PROTOCOL_SPECS.icmpv4.headerBytes).toBe(8);
  });

  it('extracts accurate field hex/binary/decimal values from sample bytes', () => {
    const ethType = extractFieldBits(PROTOCOL_SPECS.ethernet.sampleBytes, 96, 16);
    expect(ethType.hex).toBe('0x0800');

    const vlanTpid = extractFieldBits(PROTOCOL_SPECS.ethernet_8021q.sampleBytes, 96, 16);
    expect(vlanTpid.hex).toBe('0x8100');

    const vlanVid = extractFieldBits(PROTOCOL_SPECS.ethernet_8021q.sampleBytes, 116, 12);
    expect(vlanVid.decimal).toBe('100');

    const ipVer = extractFieldBits(PROTOCOL_SPECS.ipv4.sampleBytes, 0, 4);
    const ipIhl = extractFieldBits(PROTOCOL_SPECS.ipv4.sampleBytes, 4, 4);
    const ipFlags = extractFieldBits(PROTOCOL_SPECS.ipv4.sampleBytes, 48, 3);
    const ipProto = extractFieldBits(PROTOCOL_SPECS.ipv4.sampleBytes, 72, 8);
    expect(ipVer.decimal).toBe('4');
    expect(ipIhl.decimal).toBe('5');
    expect(ipFlags.binary).toBe('010');
    expect(ipFlags.hex).toBe('0x2');
    expect(ipProto.decimal).toBe('6');

    const tcpFlags = extractFieldBits(PROTOCOL_SPECS.tcp.sampleBytes, 104, 8);
    expect(tcpFlags.hex).toBe('0x02');

    const udpLen = extractFieldBits(PROTOCOL_SPECS.udp.sampleBytes, 32, 16);
    expect(udpLen.decimal).toBe('42');

    const icmpType = extractFieldBits(PROTOCOL_SPECS.icmpv4.sampleBytes, 0, 8);
    expect(icmpType.decimal).toBe('8');
  });

  it('throws when extractFieldBits goes out of bounds', () => {
    expect(() => extractFieldBits([0x00, 0x01], 12, 8)).toThrow(RangeError);
  });

  it('orders encapsulation stack from L7 down to L2', () => {
    expect(ENCAPSULATION_STACK.map((l) => l.layer)).toEqual(['L7', 'L4', 'L3', 'L2']);
  });

  it('labels ARP as L2 / L3 Boundary and validates IPv4 sampleBytes RFC 1071 checksum', () => {
    expect(PROTOCOL_SPECS.arp.layer).toBe('L2 / L3 Boundary');

    const ipCsum = extractFieldBits(PROTOCOL_SPECS.ipv4.sampleBytes, 80, 16);
    expect(ipCsum.hex).toBe('0x26e9');

    const bytes = PROTOCOL_SPECS.ipv4.sampleBytes;
    let sum = 0;
    for (let i = 0; i < bytes.length; i += 2) {
      sum += (bytes[i] << 8) | bytes[i + 1];
    }
    while (sum > 0xffff) {
      sum = (sum & 0xffff) + (sum >>> 16);
    }
    expect(sum).toBe(0xffff);
    expect(~sum & 0xffff).toBe(0);
  });
});

describe('TCP control flags calculator', () => {
  it('defines all 8 control bits from CWR (0x80) to FIN (0x01)', () => {
    expect(TCP_CONTROL_FLAGS.map((f) => f.name)).toEqual([
      'CWR',
      'ECE',
      'URG',
      'ACK',
      'PSH',
      'RST',
      'SYN',
      'FIN',
    ]);
  });

  it('computes 0x02 for SYN, 0x12 for SYN+ACK, and 0x29 for Xmas (FIN+PSH+URG)', () => {
    const syn = encodeTcpControlFlags(['SYN']);
    expect(syn.byteValue).toBe(0x02);
    expect(syn.hex).toBe('0x02');
    expect(syn.binary).toBe('00000010');

    const synAck = encodeTcpControlFlags(['SYN', 'ACK']);
    expect(synAck.byteValue).toBe(0x12);
    expect(synAck.hex).toBe('0x12');
    expect(synAck.binary).toBe('00010010');

    const xmas = encodeTcpControlFlags(['FIN', 'PSH', 'URG']);
    expect(xmas.byteValue).toBe(0x29);
    expect(xmas.hex).toBe('0x29');
    expect(xmas.binary).toBe('00101001');
    expect(xmas.presetLabel).toContain('Xmas');
  });

  it('uses tcp.flags.reset (not tcp.flags.rst) and tcp.flags.push (not tcp.flags.psh) in TShark hints', () => {
    const rstAck = encodeTcpControlFlags(['RST', 'ACK']);
    expect(rstAck.hex).toBe('0x14');
    expect(rstAck.tsharkFilterHint).toContain('tcp.flags.reset == 1');
    expect(rstAck.tsharkFilterHint).not.toContain('tcp.flags.rst');

    const pshOnly = encodeTcpControlFlags(['PSH']);
    expect(pshOnly.hex).toBe('0x08');
    expect(pshOnly.tsharkFilterHint).toContain('tcp.flags.push == 1');
    expect(pshOnly.tsharkFilterHint).not.toContain('tcp.flags.psh');
  });

  it('decodes arbitrary byte values and rejects invalid range', () => {
    const decoded = decodeTcpControlFlags(0x11);
    expect(decoded.activeFlags).toEqual(['ACK', 'FIN']);
    expect(() => decodeTcpControlFlags(256)).toThrow(RangeError);
    expect(() => decodeTcpControlFlags(-1)).toThrow(RangeError);
  });
});

describe('IPv4 flags and fragment offset encoder', () => {
  it('encodes DF=1, MF=0, byteOffset=0 as 0x4000', () => {
    const res = encodeIpv4FlagsAndOffset({ df: true, mf: false, byteOffset: 0 });
    expect(res.flagsBits3).toBe('010');
    expect(res.fragOffsetUnits).toBe(0);
    expect(res.word16Hex).toBe('0x4000');
    expect(res.tsharkFilterHint).toContain('ip.flags.df == 1');
  });

  it('encodes MF=1 and byteOffset=1480 into 185 8-byte units (0x20b9)', () => {
    const res = encodeIpv4FlagsAndOffset({ df: false, mf: true, byteOffset: 1480 });
    expect(res.flagsBits3).toBe('001');
    expect(res.fragOffsetUnits).toBe(185);
    expect(res.word16Hex).toBe('0x20b9');
    expect(res.tsharkFilterHint).toContain('ip.frag_offset == 185');
  });

  it('rejects fragment byte offsets that are not multiples of 8', () => {
    expect(() => encodeIpv4FlagsAndOffset({ df: false, mf: true, byteOffset: 100 })).toThrow(
      RangeError,
    );
    expect(() => encodeIpv4FlagsAndOffset({ df: false, mf: false, byteOffset: 65536 })).toThrow(
      RangeError,
    );
  });
});
