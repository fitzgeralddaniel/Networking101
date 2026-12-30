import { describe, expect, it } from 'vitest';
import samplePacketsJson from '../../../data/sample-packets.json';
import {
  SANDBOX_CHALLENGES,
  evaluateBpfFilter,
  evaluateDisplayFilter,
  evaluateFilter,
  type DatasetId,
  type SamplePacket,
} from '../filterEngine';

const datasets = samplePacketsJson.datasets as Record<
  DatasetId,
  { pcap: string; packets: SamplePacket[] }
>;

const baselinePackets = datasets.baseline.packets;
const portScanPackets = datasets['port-scans'].packets;
const dnsBeaconPackets = datasets['dns-beacon'].packets;
const triagePackets = datasets.triage.packets;

const syntheticVlanPacket: SamplePacket = {
  dataset: 'synthetic',
  frame: 999,
  time: 1.5,
  length: 78,
  protocol: 'TCP',
  ethSrc: '02:00:10:00:00:11',
  ethDst: '02:00:10:00:00:01',
  ethType: '0x8100',
  vlanId: 10,
  ipSrc: '198.51.100.42',
  ipDst: '203.0.113.9',
  ipProto: 6,
  ttl: 63,
  srcPort: 50000,
  dstPort: 22,
  transport: 'TCP',
  tcpFlags: { syn: true, ack: false, fin: false, rst: false, psh: false, urg: false },
  icmpType: null,
  icmpCode: null,
  arpOpcode: null,
  dnsQuery: null,
  httpMethod: null,
  httpUri: null,
  tlsHandshakeType: null,
  info: 'Synthetic VLAN 10 SSH SYN',
};

describe('Display Filter (tshark -Y style)', () => {
  it('returns all packets for an empty or whitespace expression', () => {
    const res = evaluateDisplayFilter(baselinePackets, '   ');
    expect(res.valid).toBe(true);
    expect(res.matchCount).toBe(72);
    expect(res.totalCount).toBe(72);
  });

  it('evaluates bare protocol dissectors accurately against tshark counts', () => {
    expect(evaluateDisplayFilter(baselinePackets, 'arp').matchCount).toBe(4);
    expect(evaluateDisplayFilter(baselinePackets, 'icmp').matchCount).toBe(2);
    expect(evaluateDisplayFilter(baselinePackets, 'tcp').matchCount).toBe(48);
    expect(evaluateDisplayFilter(baselinePackets, 'udp').matchCount).toBe(18);
    expect(evaluateDisplayFilter(baselinePackets, 'dns').matchCount).toBe(10);
    expect(evaluateDisplayFilter(baselinePackets, 'http').matchCount).toBe(2);
    expect(evaluateDisplayFilter(baselinePackets, 'tls').matchCount).toBe(6);
    expect(evaluateDisplayFilter(baselinePackets, 'ssh').matchCount).toBe(2);
    expect(evaluateDisplayFilter(baselinePackets, 'ntp').matchCount).toBe(6);
    expect(evaluateDisplayFilter(baselinePackets, 'dhcp').matchCount).toBe(2);
    expect(evaluateDisplayFilter(baselinePackets, 'vlan').matchCount).toBe(0);
    expect(evaluateDisplayFilter(baselinePackets, 'ip').matchCount).toBe(68);
  });

  it('handles boolean precedence (!/not > &&/and > ||/or) and parentheses', () => {
    const res1 = evaluateDisplayFilter(baselinePackets, 'arp || icmp and frame.len > 50');
    // All 4 ARP are 42 bytes; 2 ICMP are 57 bytes -> (arp) || (icmp && len>50) = 4 + 2 = 6
    expect(res1.valid).toBe(true);
    expect(res1.matchCount).toBe(6);

    const res2 = evaluateDisplayFilter(baselinePackets, '(arp || icmp) && frame.len > 50');
    expect(res2.valid).toBe(true);
    expect(res2.matchCount).toBe(2);

    const res3 = evaluateDisplayFilter(baselinePackets, 'not tcp && !udp && !arp');
    expect(res3.valid).toBe(true);
    expect(res3.matchCount).toBe(2); // 2 ICMP
  });

  it('supports IPv4 comparisons, multi-field !=, numeric ordering, and CIDR matching', () => {
    expect(evaluateDisplayFilter(baselinePackets, 'ip.addr == 10.10.10.11').matchCount).toBe(15);
    expect(evaluateDisplayFilter(baselinePackets, 'ip.addr != 10.10.10.11').matchCount).toBe(53);
    expect(evaluateDisplayFilter(baselinePackets, '!(ip.addr == 10.10.10.11)').matchCount).toBe(57);
    expect(evaluateDisplayFilter(baselinePackets, 'tcp.port == 80').matchCount).toBe(11);
    expect(evaluateDisplayFilter(baselinePackets, 'tcp.port != 80').matchCount).toBe(37);
    expect(
      evaluateDisplayFilter(
        [...baselinePackets, syntheticVlanPacket],
        'ip.src >= 198.51.100.0 && ip.src <= 198.51.100.255',
      ).matchCount,
    ).toBe(1);
    expect(evaluateDisplayFilter(baselinePackets, 'ip.addr == 10.10.20.0/24').matchCount).toBe(53);
  });

  it('evaluates TCP flags, bitmasks, VLAN, TLS, HTTP, DNS, ICMP, and ARP fields', () => {
    expect(
      evaluateDisplayFilter(portScanPackets, 'tcp.flags.syn == 1 && tcp.flags.ack == 0').matchCount,
    ).toBe(12);
    expect(evaluateDisplayFilter(portScanPackets, 'tcp.flags.reset == 1').matchCount).toBe(18);
    expect(evaluateDisplayFilter(portScanPackets, 'tcp.flags == 0x029').matchCount).toBe(6);
    expect(evaluateDisplayFilter(portScanPackets, 'tcp.flags == 0x001').matchCount).toBe(6);
    // Bare boolean field checks existence (tshark semantics), whereas == 1 checks bit value
    expect(evaluateDisplayFilter(portScanPackets, 'tcp.flags.urg').matchCount).toBe(45);
    expect(evaluateDisplayFilter(portScanPackets, 'tcp.flags.urg == 1').matchCount).toBe(6);
    expect(evaluateDisplayFilter(baselinePackets, 'tcp.flags.syn').matchCount).toBe(48);
    expect(evaluateDisplayFilter(baselinePackets, 'tcp.flags.syn == 1').matchCount).toBe(8);
    expect(
      evaluateDisplayFilter(portScanPackets, 'icmp.type == 3 && icmp.code == 3').matchCount,
    ).toBe(6);
    expect(evaluateDisplayFilter(baselinePackets, 'tls.handshake.type == 1').matchCount).toBe(2);
    expect(evaluateDisplayFilter(baselinePackets, 'http.request.method == "GET"').matchCount).toBe(
      1,
    );
    expect(
      evaluateDisplayFilter(baselinePackets, 'http.request.uri contains "/dashboard"').matchCount,
    ).toBe(1);
    expect(
      evaluateDisplayFilter(baselinePackets, 'dns.qry.name matches "portal\\.example"').matchCount,
    ).toBe(2);
    expect(evaluateDisplayFilter(triagePackets, 'arp.opcode == 2').matchCount).toBe(3);
    expect(
      evaluateDisplayFilter(triagePackets, 'arp.duplicate-address-detected').matchedFrames,
    ).toEqual([106, 107]);
    expect(
      evaluateDisplayFilter(triagePackets, 'arp.duplicate-address-frame').matchedFrames,
    ).toEqual([106, 107]);
    expect(evaluateDisplayFilter(triagePackets, 'eth.src == 02:00:66:00:00:66').matchCount).toBe(
      12,
    );
    expect(evaluateDisplayFilter([syntheticVlanPacket], 'vlan.id == 10').matchCount).toBe(1);
    expect(evaluateDisplayFilter(baselinePackets, 'frame.number <= 4').matchCount).toBe(4);
    expect(evaluateDisplayFilter(baselinePackets, 'ip.ttl == 64').matchCount).toBe(36);
  });

  it('evaluates newly added DNS, HTTP authorization, and TLS SNI display fields', () => {
    expect(evaluateDisplayFilter(baselinePackets, 'dns.flags.rcode == 3').matchCount).toBe(1);
    expect(evaluateDisplayFilter(baselinePackets, 'dns.flags.response == 1').matchCount).toBe(5);
    expect(evaluateDisplayFilter(baselinePackets, 'dns.flags.response == 0').matchCount).toBe(5);
    expect(evaluateDisplayFilter(baselinePackets, 'dns.flags.response').matchCount).toBe(10);
    expect(
      evaluateDisplayFilter(
        baselinePackets,
        'tls.handshake.extensions_server_name == "cdn.example.net"',
      ).matchCount,
    ).toBe(1);

    expect(evaluateDisplayFilter(dnsBeaconPackets, 'dns.qry.type == 16').matchCount).toBe(16);
    expect(evaluateDisplayFilter(triagePackets, 'dns.qry.type == 16').matchCount).toBe(10);
    expect(evaluateDisplayFilter(dnsBeaconPackets, 'http.authorization').matchCount).toBe(1);
    expect(
      evaluateDisplayFilter(dnsBeaconPackets, 'http.authorization contains "Basic"').matchCount,
    ).toBe(1);
    expect(
      evaluateDisplayFilter([{ ...syntheticVlanPacket, httpAuth: '' }], 'http.authorization')
        .matchCount,
    ).toBe(0);
    expect(
      evaluateDisplayFilter(
        dnsBeaconPackets,
        'tls.handshake.extensions_server_name == "www.example.com"',
      ).matchCount,
    ).toBe(1);
  });

  it('provides helpful diagnostics for BPF syntax, tcp.flags.rst, and malformed expressions', () => {
    const rstErr = evaluateDisplayFilter(portScanPackets, 'tcp.flags.rst == 1');
    expect(rstErr.valid).toBe(false);
    expect(rstErr.hint).toContain('tcp.flags.reset');

    const bpfHost = evaluateDisplayFilter(baselinePackets, 'host 10.10.10.11');
    expect(bpfHost.valid).toBe(false);
    expect(bpfHost.hint).toContain('ip.addr == 10.10.10.11');

    const bpfFlags = evaluateDisplayFilter(portScanPackets, 'tcp[tcpflags] & tcp-rst != 0');
    expect(bpfFlags.valid).toBe(false);
    expect(bpfFlags.hint).toContain('tcp.flags');

    const singleEq = evaluateDisplayFilter(baselinePackets, 'ip.addr = 10.10.10.11');
    expect(singleEq.valid).toBe(false);
    expect(singleEq.hint).toContain('==');

    const unclosed = evaluateDisplayFilter(baselinePackets, '(tcp && ip.ttl == 64');
    expect(unclosed.valid).toBe(false);
    expect(unclosed.error).toContain('(');

    const badRegex = evaluateDisplayFilter(baselinePackets, 'dns.qry.name matches "[unclosed"');
    expect(badRegex.valid).toBe(false);
  });

  it('supports set membership "in { ... }" across ports, frames, IPs, and methods', () => {
    expect(evaluateDisplayFilter(triagePackets, 'tcp.port in {80, 443}').matchCount).toBe(36);
    expect(evaluateDisplayFilter(baselinePackets, 'frame.number in {1, 2, 3}').matchCount).toBe(3);
    expect(
      evaluateDisplayFilter(baselinePackets, 'ip.src in {10.10.10.11, 10.10.10.12}').matchCount,
    ).toBe(19);
    expect(
      evaluateDisplayFilter(dnsBeaconPackets, 'http.request.method in {"GET", "POST"}').matchCount,
    ).toBe(13);

    expect(evaluateDisplayFilter(triagePackets, 'tcp.port in {}').valid).toBe(false);
    expect(evaluateDisplayFilter(triagePackets, 'tcp.port in {80, 443').valid).toBe(false);
  });
});

describe('BPF Filter (tcpdump style)', () => {
  it('evaluates protocol primitives, ports, hosts, ether, VLAN, and CIDR nets accurately', () => {
    expect(evaluateBpfFilter(baselinePackets, 'arp').matchCount).toBe(4);
    expect(evaluateBpfFilter(baselinePackets, 'icmp').matchCount).toBe(2);
    expect(evaluateBpfFilter(baselinePackets, 'tcp').matchCount).toBe(48);
    expect(evaluateBpfFilter(baselinePackets, 'udp').matchCount).toBe(18);
    expect(evaluateBpfFilter(baselinePackets, 'ip').matchCount).toBe(68);
    expect(evaluateBpfFilter(baselinePackets, 'tcp port 443').matchCount).toBe(26);
    expect(evaluateBpfFilter(baselinePackets, 'udp port 53').matchCount).toBe(10);
    expect(evaluateBpfFilter(baselinePackets, 'port 22').matchCount).toBe(11);
    expect(evaluateBpfFilter(baselinePackets, 'host 10.10.10.11').matchCount).toBe(17);
    expect(evaluateBpfFilter(baselinePackets, 'ip and host 10.10.10.11').matchCount).toBe(15);
    expect(evaluateBpfFilter(baselinePackets, 'src host 10.10.10.11').matchCount).toBe(9);
    expect(evaluateBpfFilter(baselinePackets, 'dst host 10.10.10.11').matchCount).toBe(8);
    expect(evaluateBpfFilter(baselinePackets, 'ip src host 10.10.10.11').matchCount).toBe(8);
    expect(evaluateBpfFilter(baselinePackets, 'net 10.10.10.0/24').matchCount).toBe(59);
    expect(evaluateBpfFilter(baselinePackets, 'ip and net 10.10.10.0/24').matchCount).toBe(55);
    expect(evaluateBpfFilter(triagePackets, 'host 10.10.10.1').matchCount).toBe(4);
    expect(evaluateBpfFilter(triagePackets, 'net 198.51.100.0/24').matchCount).toBe(18);
    expect(evaluateBpfFilter(triagePackets, 'ether host 02:00:66:00:00:66').matchCount).toBe(21);
    expect(evaluateBpfFilter([syntheticVlanPacket], 'vlan 10 and tcp dst port 22').matchCount).toBe(
      1,
    );
  });

  it('distinguishes tshark UDP dissection vs tcpdump L4 UDP on port-scans ICMP error payloads', () => {
    // tshark -Y "udp" matches 12 (6 UDP probes + 6 ICMP errors embedding UDP); tcpdump "udp" matches 6
    expect(evaluateDisplayFilter(portScanPackets, 'udp').matchCount).toBe(12);
    expect(evaluateBpfFilter(portScanPackets, 'udp').matchCount).toBe(6);
    expect(evaluateDisplayFilter(portScanPackets, 'udp.port == 53').matchCount).toBe(2);
    expect(evaluateBpfFilter(portScanPackets, 'port 53').matchCount).toBe(1);
  });

  it('evaluates tcp[tcpflags] bitmask expressions accurately', () => {
    expect(evaluateBpfFilter(portScanPackets, 'tcp[tcpflags] & tcp-rst != 0').matchCount).toBe(18);
    expect(
      evaluateBpfFilter(portScanPackets, 'tcp[tcpflags] == (tcp-fin|tcp-push|tcp-urg)').matchCount,
    ).toBe(6);
    expect(evaluateBpfFilter(baselinePackets, 'tcp[tcpflags] & tcp-syn != 0').matchCount).toBe(8);
    expect(
      evaluateBpfFilter(portScanPackets, 'tcp[tcpflags] & (tcp-syn|tcp-ack) == 0').matchCount,
    ).toBe(15);
  });

  it('supports single = synonym and icmp[icmptype] / icmp[icmpcode] comparisons in BPF mode', () => {
    expect(
      evaluateBpfFilter(portScanPackets, 'icmp[icmptype] == 3 && icmp[icmpcode] == 3').matchCount,
    ).toBe(6);
    expect(
      evaluateBpfFilter(portScanPackets, 'icmp[icmptype] = 3 and icmp[icmpcode] = 3').matchCount,
    ).toBe(6);
    expect(evaluateBpfFilter(portScanPackets, 'icmp[icmptype] != 3').matchCount).toBe(0);
    expect(evaluateBpfFilter(baselinePackets, 'icmp[icmptype] = 8').matchCount).toBe(1);
    expect(evaluateBpfFilter(baselinePackets, 'icmp[icmptype] != 8').matchCount).toBe(1);
    expect(evaluateBpfFilter(baselinePackets, 'tcp[tcpflags] & tcp-syn = 2').matchCount).toBe(8);
  });

  it('provides helpful diagnostics for display-filter syntax and tcp-psh typos in BPF mode', () => {
    const ipAddr = evaluateBpfFilter(baselinePackets, 'ip.addr == 10.10.10.11');
    expect(ipAddr.valid).toBe(false);
    expect(ipAddr.hint).toContain('host 10.10.10.11');

    const tcpPort = evaluateBpfFilter(baselinePackets, 'tcp.port == 443');
    expect(tcpPort.valid).toBe(false);
    expect(tcpPort.hint).toContain('tcp port 443');

    const dnsBare = evaluateBpfFilter(baselinePackets, 'dns');
    expect(dnsBare.valid).toBe(false);
    expect(dnsBare.hint).toContain('udp port 53');

    const pshTypo = evaluateBpfFilter(portScanPackets, 'tcp[tcpflags] & tcp-psh != 0');
    expect(pshTypo.valid).toBe(false);
    expect(pshTypo.hint).toContain('tcp-push');

    const badNet = evaluateBpfFilter(baselinePackets, 'net 10.10.10.0/33');
    expect(badNet.valid).toBe(false);
  });
});

describe('Cross-checked real PCAP & challenge expectations', () => {
  it('matches every curated SANDBOX_CHALLENGE exact count and frame list', () => {
    for (const ch of SANDBOX_CHALLENGES) {
      const pkts = datasets[ch.dataset].packets;
      const res = evaluateFilter(pkts, ch.mode, ch.sampleSolution);
      expect(res.valid, `Challenge ${ch.id} failed: ${res.error}`).toBe(true);
      expect(res.matchCount, `Challenge ${ch.id} count mismatch`).toBe(ch.expectedCount);
      expect(res.matchedFrames, `Challenge ${ch.id} frames mismatch`).toEqual(ch.expectedFrames);
    }
  });

  it('matches additional tshark & tcpdump verified dataset counts', () => {
    expect(
      evaluateDisplayFilter(dnsBeaconPackets, 'dns.qry.name contains "tunnel.example.net"')
        .matchCount,
    ).toBe(24);
    expect(
      evaluateDisplayFilter(dnsBeaconPackets, 'http.request.method == "POST"').matchCount,
    ).toBe(1);
    expect(
      evaluateDisplayFilter(
        dnsBeaconPackets,
        'http.request.method == "GET" && http.request.uri contains "/poll"',
      ).matchCount,
    ).toBe(4);
    expect(evaluateBpfFilter(dnsBeaconPackets, 'tcp port 8080').matchCount).toBe(48);
    expect(evaluateBpfFilter(dnsBeaconPackets, 'tcp port 8443').matchCount).toBe(24);
    expect(evaluateBpfFilter(dnsBeaconPackets, 'host 198.51.100.77').matchCount).toBe(72);

    expect(evaluateBpfFilter(portScanPackets, 'host 203.0.113.45').matchCount).toBe(36);
    expect(evaluateBpfFilter(portScanPackets, 'host 10.10.10.66').matchCount).toBe(21);

    expect(evaluateDisplayFilter(triagePackets, 'ip.dst == 198.51.100.77').matchCount).toBe(12);
    expect(
      evaluateDisplayFilter(triagePackets, 'http.request.uri contains "/checkin"').matchCount,
    ).toBe(3);
    expect(evaluateBpfFilter(triagePackets, 'host 10.10.10.66').matchCount).toBe(17);
    expect(evaluateBpfFilter(triagePackets, 'host 198.51.100.77').matchCount).toBe(18);
  });
});
