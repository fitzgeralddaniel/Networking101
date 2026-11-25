import { describe, expect, it } from 'vitest';
import { encodeIpv4FlagsAndOffset, encodeTcpControlFlags } from '../packetSpecs';
import { allocateVlsm, analyzeCidr } from '../subnetting';
import { simulateTcpScenario } from '../tcpStateMachine';

describe('Module 1 lesson & guide examples: IPv4 fragmentation & TCP flags', () => {
  it('encodes unfragmented DF=1 and 2000B ICMP MTU fragment headers (m01-ethernet-framing-mtu.pcap)', () => {
    const dfUnfrag = encodeIpv4FlagsAndOffset({ df: true, mf: false, byteOffset: 0 });
    expect(dfUnfrag.flagsBits3).toBe('010');
    expect(dfUnfrag.fragOffsetUnits).toBe(0);
    expect(dfUnfrag.word16Hex).toBe('0x4000');

    // Frame 8 / Frame 10: Fragment 1 (1480B IP payload, MF=1, offset 0)
    const frag1 = encodeIpv4FlagsAndOffset({ df: false, mf: true, byteOffset: 0 });
    expect(frag1.flagsBits3).toBe('001');
    expect(frag1.fragOffsetUnits).toBe(0);
    expect(frag1.word16Hex).toBe('0x2000');
    expect(frag1.tsharkFilterHint).toBe(
      'ip.flags.df == 0 && ip.flags.mf == 1 && ip.frag_offset == 0',
    );

    // Frame 9 / Frame 11: Fragment 2 (528B IP payload, MF=0, byteOffset=1480 -> 185 * 8)
    const frag2 = encodeIpv4FlagsAndOffset({ df: false, mf: false, byteOffset: 1480 });
    expect(frag2.flagsBits3).toBe('000');
    expect(frag2.fragOffsetUnits).toBe(185);
    expect(frag2.word16Hex).toBe('0x00b9');
    expect(frag2.tsharkFilterHint).toBe(
      'ip.flags.df == 0 && ip.flags.mf == 0 && ip.frag_offset == 185',
    );
  });

  it('computes 3rd-fragment offset for 3000B payload KnowledgeCheck example', () => {
    const frag3 = encodeIpv4FlagsAndOffset({ df: false, mf: false, byteOffset: 2960 });
    expect(frag3.fragOffsetUnits).toBe(370);
  });

  it('encodes standard TCP flag combinations with wireshark-accurate reset filter hint', () => {
    expect(encodeTcpControlFlags(['SYN']).hex).toBe('0x02');
    expect(encodeTcpControlFlags(['SYN', 'ACK']).hex).toBe('0x12');
    expect(encodeTcpControlFlags(['PSH', 'ACK']).hex).toBe('0x18');
    expect(encodeTcpControlFlags(['FIN', 'ACK']).hex).toBe('0x11');

    const rstAck = encodeTcpControlFlags(['RST', 'ACK']);
    expect(rstAck.hex).toBe('0x14');
    expect(rstAck.tsharkFilterHint).toContain('tcp.flags.reset == 1');
  });
});

describe('Module 2 lesson & guide examples: CIDR, /31, /32, and VLSM', () => {
  it('verifies single-octet /26 worked example (192.168.10.145/26)', () => {
    const res = analyzeCidr('192.168.10.145/26');
    expect(res.networkAddress).toBe('192.168.10.128');
    expect(res.broadcastAddress).toBe('192.168.10.191');
    expect(res.netmask).toBe('255.255.255.192');
    expect(res.wildcardMask).toBe('0.0.0.63');
    expect(res.firstUsable).toBe('192.168.10.129');
    expect(res.lastUsable).toBe('192.168.10.190');
    expect(res.usableHostCount).toBe(62);
    expect(res.totalAddresses).toBe(64);
  });

  it('verifies cross-octet /20 worked example (172.16.45.200/20)', () => {
    const res = analyzeCidr('172.16.45.200/20');
    expect(res.networkAddress).toBe('172.16.32.0');
    expect(res.broadcastAddress).toBe('172.16.47.255');
    expect(res.netmask).toBe('255.255.240.0');
    expect(res.wildcardMask).toBe('0.0.15.255');
    expect(res.firstUsable).toBe('172.16.32.1');
    expect(res.lastUsable).toBe('172.16.47.254');
    expect(res.totalAddresses).toBe(4096);
    expect(res.usableHostCount).toBe(4094);
    expect(res.bitBoundaryIndex).toBe(20);
  });

  it('verifies RFC 3021 /31 point-to-point and /32 host route edge cases', () => {
    const p2p = analyzeCidr('10.10.99.2/31');
    expect(p2p.isPointToPoint).toBe(true);
    expect(p2p.networkAddress).toBe('10.10.99.2');
    expect(p2p.broadcastAddress).toBe('10.10.99.3');
    expect(p2p.netmask).toBe('255.255.255.254');
    expect(p2p.usableHostCount).toBe(2);
    expect(p2p.firstUsable).toBe('10.10.99.2');
    expect(p2p.lastUsable).toBe('10.10.99.3');

    const host = analyzeCidr('10.10.20.53/32');
    expect(host.isHostRoute).toBe(true);
    expect(host.netmask).toBe('255.255.255.255');
    expect(host.wildcardMask).toBe('0.0.0.0');
    expect(host.usableHostCount).toBe(1);
    expect(host.firstUsable).toBe('10.10.20.53');
    expect(host.lastUsable).toBe('10.10.20.53');
  });

  it('verifies VLSM allocation plan on 10.20.0.0/24 with RFC 3021 /31 enabled', () => {
    const plan = allocateVlsm(
      '10.20.0.0/24',
      [
        { name: 'Engineering', hosts: 60 },
        { name: 'App-Servers', hosts: 25 },
        { name: 'Ops-Mgmt', hosts: 10 },
        { name: 'P2P-Uplink', hosts: 2 },
      ],
      { allowRfc3021: true },
    );

    expect(plan.fits).toBe(true);
    expect(plan.totalAllocatedAddresses).toBe(114);
    expect(plan.remainingAddresses).toBe(142);
    expect(plan.utilizationPercent).toBe(44.53);

    expect(plan.allocations.map((a) => a.cidr)).toEqual([
      '10.20.0.0/26',
      '10.20.0.64/27',
      '10.20.0.96/28',
      '10.20.0.112/31',
    ]);
    expect(plan.allocations[0].firstUsable).toBe('10.20.0.1');
    expect(plan.allocations[0].lastUsable).toBe('10.20.0.62');
    expect(plan.allocations[3].firstUsable).toBe('10.20.0.112');
    expect(plan.allocations[3].lastUsable).toBe('10.20.0.113');
  });

  it('verifies Module 2 Lab Part A CIDR, RFC 3021 /31, and VLSM plan on 10.30.0.0/23', () => {
    const base = analyzeCidr('10.30.1.45/23');
    expect(base.networkAddress).toBe('10.30.0.0');
    expect(base.broadcastAddress).toBe('10.30.1.255');
    expect(base.netmask).toBe('255.255.254.0');
    expect(base.wildcardMask).toBe('0.0.1.255');
    expect(base.firstUsable).toBe('10.30.0.1');
    expect(base.lastUsable).toBe('10.30.1.254');
    expect(base.usableHostCount).toBe(510);
    expect(base.totalAddresses).toBe(512);

    const uplink = analyzeCidr('10.30.1.192/31');
    expect(uplink.isPointToPoint).toBe(true);
    expect(uplink.netmask).toBe('255.255.255.254');
    expect(uplink.wildcardMask).toBe('0.0.0.1');
    expect(uplink.usableHostCount).toBe(2);
    expect(uplink.firstUsable).toBe('10.30.1.192');
    expect(uplink.lastUsable).toBe('10.30.1.193');

    const plan = allocateVlsm(
      '10.30.0.0/23',
      [
        { name: 'Workstations', hosts: 120 },
        { name: 'App-Servers', hosts: 50 },
        { name: 'Admin-Ops', hosts: 25 },
        { name: 'DMZ-Web', hosts: 12 },
        { name: 'Core-Uplink-A', hosts: 2 },
        { name: 'Core-Uplink-B', hosts: 2 },
      ],
      { allowRfc3021: true },
    );

    expect(plan.fits).toBe(true);
    expect(plan.totalAllocatedAddresses).toBe(244);
    expect(plan.remainingAddresses).toBe(268);
    expect(plan.utilizationPercent).toBe(47.66);

    expect(plan.allocations.map((a) => a.cidr)).toEqual([
      '10.30.0.0/25',
      '10.30.0.128/26',
      '10.30.0.192/27',
      '10.30.0.224/28',
      '10.30.0.240/31',
      '10.30.0.242/31',
    ]);
    expect(plan.allocations.map((a) => a.wildcardMask)).toEqual([
      '0.0.0.127',
      '0.0.0.63',
      '0.0.0.31',
      '0.0.0.15',
      '0.0.0.1',
      '0.0.0.1',
    ]);
  });
});

describe('Module 2 lesson & guide examples: TCP FSM and SEQ/ACK arithmetic', () => {
  it('tracks exact SEQ/ACK transitions for ISN_C=100000 and ISN_S=500000', () => {
    const sim = simulateTcpScenario('handshake-data-teardown', {
      clientIsn: 100000,
      serverIsn: 500000,
    });

    // Step 1: SYN (100000 -> 100001)
    expect(sim.steps[1].packet?.seq).toBe(100000);
    expect(sim.steps[1].clientNextSeq).toBe(100001);
    expect(sim.steps[1].clientStateAfter).toBe('SYN_SENT');

    // Step 2: SYN+ACK (500000 -> 500001, ACK=100001)
    expect(sim.steps[2].packet?.seq).toBe(500000);
    expect(sim.steps[2].packet?.ack).toBe(100001);
    expect(sim.steps[2].serverNextSeq).toBe(500001);
    expect(sim.steps[2].serverStateAfter).toBe('SYN_RECEIVED');

    // Step 3: ACK -> ESTABLISHED
    expect(sim.steps[3].packet?.seq).toBe(100001);
    expect(sim.steps[3].packet?.ack).toBe(500001);
    expect(sim.steps[3].clientStateAfter).toBe('ESTABLISHED');
    expect(sim.steps[3].serverStateAfter).toBe('ESTABLISHED');

    // Step 4 & 5: 18B request + 32B response inside simulator
    expect(sim.steps[4].clientNextSeq).toBe(100019);
    expect(sim.steps[5].packet?.ack).toBe(100019);
    expect(sim.steps[5].serverNextSeq).toBe(500033);

    // Step 7..10: 4-way FIN teardown increments each side by 1 phantom sequence number
    expect(sim.steps[7].clientStateAfter).toBe('FIN_WAIT_1');
    expect(sim.steps[7].clientNextSeq).toBe(100020);
    expect(sim.steps[8].clientStateAfter).toBe('FIN_WAIT_2');
    expect(sim.steps[8].serverStateAfter).toBe('CLOSE_WAIT');
    expect(sim.steps[9].serverStateAfter).toBe('LAST_ACK');
    expect(sim.steps[9].serverNextSeq).toBe(500034);
    expect(sim.steps[10].clientStateAfter).toBe('TIME_WAIT');
    expect(sim.steps[10].serverStateAfter).toBe('CLOSED');
    expect(sim.steps[10].packet?.ack).toBe(500034);
  });

  it('tracks RST+ACK refusal for closed port with ISN_C=200000', () => {
    const rstSim = simulateTcpScenario('rst-refusal', { clientIsn: 200000 });
    expect(rstSim.steps[1].packet?.flags).toEqual(['SYN']);
    expect(rstSim.steps[1].packet?.seq).toBe(200000);
    expect(rstSim.steps[2].packet?.flags).toEqual(['RST', 'ACK']);
    expect(rstSim.steps[2].packet?.seq).toBe(0);
    expect(rstSim.steps[2].packet?.ack).toBe(200001);
    expect(rstSim.steps[2].clientStateAfter).toBe('CLOSED');
    expect(rstSim.steps[2].serverStateAfter).toBe('CLOSED');
  });
});
