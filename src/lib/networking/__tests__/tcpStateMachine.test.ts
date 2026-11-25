import { describe, expect, it } from 'vitest';
import {
  TCP_STATE_DESCRIPTIONS,
  WELL_KNOWN_PROTOCOL_FLOWS,
  simulateTcpScenario,
} from '../tcpStateMachine';

describe('TCP state machine simulator', () => {
  it('simulates full 3-way handshake, data transfer SEQ/ACK math, and 4-way FIN teardown', () => {
    const sim = simulateTcpScenario('handshake-data-teardown', {
      clientIsn: 1000,
      serverIsn: 5000,
    });

    expect(sim.steps).toHaveLength(12);
    expect(sim.steps[0].clientStateAfter).toBe('CLOSED');
    expect(sim.steps[0].serverStateAfter).toBe('LISTEN');

    // Step 1: SYN
    expect(sim.steps[1].clientStateAfter).toBe('SYN_SENT');
    expect(sim.steps[1].packet?.flags).toEqual(['SYN']);
    expect(sim.steps[1].packet?.seq).toBe(1000);
    expect(sim.steps[1].clientNextSeq).toBe(1001);

    // Step 2: SYN+ACK
    expect(sim.steps[2].serverStateAfter).toBe('SYN_RECEIVED');
    expect(sim.steps[2].packet?.flags).toEqual(['SYN', 'ACK']);
    expect(sim.steps[2].packet?.seq).toBe(5000);
    expect(sim.steps[2].packet?.ack).toBe(1001);
    expect(sim.steps[2].serverNextSeq).toBe(5001);

    // Step 3: ACK -> ESTABLISHED
    expect(sim.steps[3].clientStateAfter).toBe('ESTABLISHED');
    expect(sim.steps[3].serverStateAfter).toBe('ESTABLISHED');
    expect(sim.steps[3].packet?.seq).toBe(1001);
    expect(sim.steps[3].packet?.ack).toBe(5001);

    // Step 4: 18B client data
    expect(sim.steps[4].packet?.payloadBytes).toBe(18);
    expect(sim.steps[4].clientNextSeq).toBe(1019);

    // Step 5: 32B server response piggybacking ACK=1019
    expect(sim.steps[5].packet?.ack).toBe(1019);
    expect(sim.steps[5].packet?.payloadBytes).toBe(32);
    expect(sim.steps[5].serverNextSeq).toBe(5033);

    // Step 6: Client ACK=5033
    expect(sim.steps[6].packet?.ack).toBe(5033);

    // Step 7-11: Graceful 4-way FIN teardown
    expect(sim.steps[7].clientStateAfter).toBe('FIN_WAIT_1');
    expect(sim.steps[7].clientNextSeq).toBe(1020);
    expect(sim.steps[8].clientStateAfter).toBe('FIN_WAIT_2');
    expect(sim.steps[8].serverStateAfter).toBe('CLOSE_WAIT');
    expect(sim.steps[9].serverStateAfter).toBe('LAST_ACK');
    expect(sim.steps[9].serverNextSeq).toBe(5034);
    expect(sim.steps[10].clientStateAfter).toBe('TIME_WAIT');
    expect(sim.steps[10].serverStateAfter).toBe('CLOSED');
    expect(sim.steps[10].packet?.ack).toBe(5034);
    // Step 11: 2*MSL Expiry
    expect(sim.steps[11].clientStateAfter).toBe('CLOSED');

    // Uses plaintext HTTP port 80 (not 443) and exact payloadPreview byte lengths
    expect(sim.steps[0].explanation).toContain('port 80');
    for (const step of sim.steps) {
      if (step.packet) {
        expect(step.packet.srcLabel).not.toContain(':443');
        expect(step.packet.dstLabel).not.toContain(':443');
        if (step.packet.payloadPreview !== undefined) {
          expect(step.packet.payloadPreview.length).toBe(step.packet.payloadBytes);
        }
      }
    }
  });

  it('simulates RST refusal on closed port using tcp.flags.reset filter', () => {
    const sim = simulateTcpScenario('rst-refusal', { clientIsn: 2500 });
    expect(sim.steps).toHaveLength(3);
    expect(sim.steps[1].clientStateAfter).toBe('SYN_SENT');
    expect(sim.steps[2].packet?.flags).toEqual(['RST', 'ACK']);
    expect(sim.steps[2].packet?.ack).toBe(2501);
    expect(sim.steps[2].packet?.tsharkFilter).toBe('tcp.flags.reset == 1');
    expect(sim.steps[2].clientStateAfter).toBe('CLOSED');
  });

  it('simulates half-open SYN_RECEIVED flood contrast', () => {
    const sim = simulateTcpScenario('syn-flood');
    expect(sim.steps[0].clientStateAfter).toBe('CLOSED');
    expect(sim.steps.some((s) => s.serverStateAfter === 'SYN_RECEIVED')).toBe(true);
    expect(sim.steps.some((s) => s.backlogHalfOpenCount >= 128)).toBe(true);
    expect(sim.steps[sim.steps.length - 1].serverStateAfter).toBe('ESTABLISHED');
  });

  it('wraps 32-bit sequence increments modulo 2^32', () => {
    const sim = simulateTcpScenario('handshake-data-teardown', {
      clientIsn: 0xffffffff,
      serverIsn: 0xfffffffe,
    });
    expect(sim.steps[1].packet?.seq).toBe(0xffffffff);
    expect(sim.steps[1].clientNextSeq).toBe(0);
    expect(sim.steps[2].packet?.ack).toBe(0);
    expect(sim.steps[2].serverNextSeq).toBe(0xffffffff);
    expect(sim.steps[4].clientNextSeq).toBe(18);
    expect(sim.steps[7].clientNextSeq).toBe(19);
  });

  it('rejects negative ISNs', () => {
    expect(() => simulateTcpScenario('rst-refusal', { clientIsn: -5 })).toThrow(RangeError);
  });

  it('provides descriptions for all 11 TCP FSM states and all 8 well-known flows', () => {
    const requiredStates = [
      'CLOSED',
      'LISTEN',
      'SYN_SENT',
      'SYN_RECEIVED',
      'ESTABLISHED',
      'FIN_WAIT_1',
      'FIN_WAIT_2',
      'CLOSE_WAIT',
      'LAST_ACK',
      'TIME_WAIT',
    ] as const;

    for (const s of requiredStates) {
      expect(TCP_STATE_DESCRIPTIONS[s].length).toBeGreaterThan(10);
    }

    const ids = WELL_KNOWN_PROTOCOL_FLOWS.map((f) => f.id);
    expect(ids).toEqual(['arp', 'dhcp', 'dns', 'icmp', 'http', 'https', 'ssh', 'ntp']);
  });
});
