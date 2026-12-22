import { describe, expect, it } from 'vitest';
import { evaluateViewerFilter, type ViewerPacket } from '../wiresharkFilter';

const samplePackets: ViewerPacket[] = [
  {
    frame: 1,
    time: 0.0,
    src: '10.10.10.11',
    dst: 'ff:ff:ff:ff:ff:ff',
    protocol: 'ARP',
    length: 42,
    info: 'Who has 10.10.10.1? Tell 10.10.10.11',
    colorGroup: 'arp',
    ethSrc: '02:00:10:00:00:11',
    ethDst: 'ff:ff:ff:ff:ff:ff',
    ethType: '0x0806',
    vlanId: null,
    ipSrc: null,
    ipDst: null,
    isIpv6: false,
    ttl: null,
    ipId: null,
    ipFlagsDf: null,
    ipFlagsMf: null,
    ipFragOffset: null,
    transport: null,
    srcPort: null,
    dstPort: null,
    tcpFlags: null,
    icmpType: null,
    icmpCode: null,
    arpOpcode: 1,
    arpSrcIp: '10.10.10.11',
    arpDstIp: '10.10.10.1',
    dnsQuery: null,
    dnsQtype: null,
    dnsRcode: null,
    dnsIsResponse: null,
    dhcpType: null,
    httpMethod: null,
    httpUri: null,
    httpCode: null,
    httpAuth: null,
    tlsHandshakeType: null,
    tlsSni: null,
    plainEnglish: 'ARP request',
    layers: [],
  },
  {
    frame: 2,
    time: 0.01,
    src: '10.10.10.11',
    dst: '10.10.20.20',
    protocol: 'TCP',
    length: 74,
    info: '52100 -> 80 [SYN]',
    colorGroup: 'tcp',
    ethSrc: '02:00:10:00:00:11',
    ethDst: '02:00:10:00:00:01',
    ethType: '0x8100',
    vlanId: 10,
    ipSrc: '10.10.10.11',
    ipDst: '10.10.20.20',
    isIpv6: false,
    ttl: 64,
    ipId: '0x1a2b',
    ipFlagsDf: true,
    ipFlagsMf: false,
    ipFragOffset: 0,
    transport: 'TCP',
    srcPort: 52100,
    dstPort: 80,
    tcpFlags: { syn: true, ack: false, fin: false, rst: false, psh: false, urg: false },
    icmpType: null,
    icmpCode: null,
    arpOpcode: null,
    arpSrcIp: null,
    arpDstIp: null,
    dnsQuery: null,
    dnsQtype: null,
    dnsRcode: null,
    dnsIsResponse: null,
    dhcpType: null,
    httpMethod: null,
    httpUri: null,
    httpCode: null,
    httpAuth: null,
    tlsHandshakeType: null,
    tlsSni: null,
    plainEnglish: 'TCP SYN',
    layers: [],
  },
  {
    frame: 3,
    time: 0.02,
    src: '10.10.10.11',
    dst: '10.10.20.53',
    protocol: 'DNS',
    length: 80,
    info: 'Standard query A portal.example.com',
    colorGroup: 'dns',
    ethSrc: '02:00:10:00:00:11',
    ethDst: '02:00:10:00:00:01',
    ethType: '0x0800',
    vlanId: null,
    ipSrc: '10.10.10.11',
    ipDst: '10.10.20.53',
    isIpv6: false,
    ttl: 64,
    ipId: '0x2222',
    ipFlagsDf: true,
    ipFlagsMf: false,
    ipFragOffset: 0,
    transport: 'UDP',
    srcPort: 55111,
    dstPort: 53,
    tcpFlags: null,
    icmpType: null,
    icmpCode: null,
    arpOpcode: null,
    arpSrcIp: null,
    arpDstIp: null,
    dnsQuery: 'portal.example.com',
    dnsQtype: 1,
    dnsRcode: null,
    dnsIsResponse: false,
    dhcpType: null,
    httpMethod: null,
    httpUri: null,
    httpCode: null,
    httpAuth: null,
    tlsHandshakeType: null,
    tlsSni: null,
    plainEnglish: 'DNS query',
    layers: [],
  },
];

describe('wiresharkFilter', () => {
  it('filters by bare protocol keywords and boolean expressions', () => {
    expect(evaluateViewerFilter('arp', samplePackets).matchedFrames).toEqual([1]);
    expect(evaluateViewerFilter('dns || vlan.id == 10', samplePackets).matchedFrames).toEqual([
      2, 3,
    ]);
    expect(evaluateViewerFilter('tcp && !vlan.id', samplePackets).matchedFrames).toEqual([]);
  });

  it('filters by IP, TCP flags, and DNS query substring', () => {
    expect(
      evaluateViewerFilter('tcp.flags.syn == 1 && tcp.flags.ack == 0', samplePackets).matchedFrames,
    ).toEqual([2]);
    expect(evaluateViewerFilter('ip.id == 0x1a2b', samplePackets).matchedFrames).toEqual([2]);
    expect(
      evaluateViewerFilter('dns.qry.name contains "portal"', samplePackets).matchedFrames,
    ).toEqual([3]);
  });

  it('returns invalid status on unknown fields or malformed syntax', () => {
    const res = evaluateViewerFilter('unknown.field == 1', samplePackets);
    expect(res.valid).toBe(false);
    expect(res.error).toContain('unknown.field');
  });

  it('matches Wireshark 4.x all_ne semantics for != vs !(field == val)', () => {
    expect(evaluateViewerFilter('ip.addr != 10.10.20.20', samplePackets).matchedFrames).toEqual([
      3,
    ]);
    expect(evaluateViewerFilter('!(ip.addr == 10.10.20.20)', samplePackets).matchedFrames).toEqual([
      1, 3,
    ]);
    expect(
      evaluateViewerFilter('eth.addr != 02:00:10:00:00:01', samplePackets).matchedFrames,
    ).toEqual([1]);
    expect(evaluateViewerFilter('tcp.port != 80', samplePackets).matchedFrames).toEqual([]);
  });

  it('supports IPv4 CIDR, frame.number, DNS response flag, TLS SNI, HTTP auth, ARP duplicate, and quoted ICMP headers', () => {
    const extended: ViewerPacket[] = [
      {
        ...samplePackets[0],
        frame: 4,
        info: '10.10.10.11 is at 02:00:66:00:00:66',
        arpOpcode: 2,
        arpDuplicate: true,
      },
      {
        ...samplePackets[1],
        frame: 5,
        protocol: 'HTTP',
        httpMethod: 'POST',
        httpAuth: 'Basic ZGVtbzpkZW1v',
        tlsHandshakeType: 1,
        tlsSni: 'app.example.com',
      },
      {
        ...samplePackets[2],
        frame: 6,
        protocol: 'ICMP',
        transport: null,
        srcPort: null,
        dstPort: null,
        quotedTransport: 'UDP',
        quotedSrcPort: 50000,
        quotedDstPort: 33434,
        icmpType: 11,
        icmpCode: 0,
        dnsQuery: null,
        dnsIsResponse: null,
      },
    ];
    const all = [...samplePackets, ...extended];

    expect(evaluateViewerFilter('ip.addr == 10.10.20.0/24', all).matchedFrames).toEqual([
      2, 3, 5, 6,
    ]);
    expect(evaluateViewerFilter('ip.addr == 10.10.20.0/33', all).valid).toBe(false);
    expect(evaluateViewerFilter('frame.number <= 2', all).matchedFrames).toEqual([1, 2]);
    expect(evaluateViewerFilter('dns.flags.response == 0', all).matchedFrames).toEqual([3]);
    expect(
      evaluateViewerFilter('tls.handshake.extensions_server_name == "app.example.com"', all)
        .matchedFrames,
    ).toEqual([5]);
    expect(evaluateViewerFilter('tls.handshake.type == 1', all).matchedFrames).toEqual([5]);
    expect(evaluateViewerFilter('http.authorization contains "Basic"', all).matchedFrames).toEqual([
      5,
    ]);
    expect(evaluateViewerFilter('arp.duplicate-address-detected', all).matchedFrames).toEqual([4]);
    expect(evaluateViewerFilter('arp.duplicate-address-frame', all).matchedFrames).toEqual([4]);
    expect(evaluateViewerFilter('udp', all).matchedFrames).toEqual([3, 6]);
    expect(evaluateViewerFilter('udp.dstport == 33434', all).matchedFrames).toEqual([6]);
  });
});
