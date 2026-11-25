export type TcpState =
  | 'CLOSED'
  | 'LISTEN'
  | 'SYN_SENT'
  | 'SYN_RECEIVED'
  | 'ESTABLISHED'
  | 'FIN_WAIT_1'
  | 'FIN_WAIT_2'
  | 'CLOSE_WAIT'
  | 'LAST_ACK'
  | 'TIME_WAIT'
  | 'CLOSING';

export type TcpScenarioId = 'handshake-data-teardown' | 'rst-refusal' | 'syn-flood';

export type TcpSegmentFlag = 'CWR' | 'ECE' | 'URG' | 'ACK' | 'PSH' | 'RST' | 'SYN' | 'FIN';

export interface TcpPacketSegment {
  direction: 'C->S' | 'S->C';
  srcLabel: string;
  dstLabel: string;
  flags: readonly TcpSegmentFlag[];
  seq: number;
  ack: number;
  payloadBytes: number;
  payloadPreview?: string;
  seqConsumed: number;
  tsharkFilter: string;
}

export interface TcpSimulationStep {
  stepIndex: number;
  title: string;
  clientStateBefore: TcpState;
  clientStateAfter: TcpState;
  serverStateBefore: TcpState;
  serverStateAfter: TcpState;
  clientNextSeq: number;
  serverNextSeq: number;
  backlogHalfOpenCount: number;
  packet: TcpPacketSegment | null;
  seqAckMathNote: string;
  explanation: string;
}

export interface TcpScenarioDefinition {
  id: TcpScenarioId;
  name: string;
  rfc: string;
  summary: string;
  steps: readonly TcpSimulationStep[];
}

export interface TcpSimulationOptions {
  clientIsn?: number;
  serverIsn?: number;
}

export interface ProtocolPortReference {
  id: string;
  protocol: string;
  layer: string;
  transportAndPorts: string;
  rfc: string;
  flowSteps: readonly string[];
  notes: string;
}

export const TCP_STATE_DESCRIPTIONS: Record<TcpState, string> = {
  CLOSED: 'No connection state exists; socket is closed.',
  LISTEN: 'Server socket is passively waiting for an incoming SYN.',
  SYN_SENT: 'Client sent SYN and is waiting for matching SYN+ACK.',
  SYN_RECEIVED: 'Server received SYN, sent SYN+ACK, and is waiting for final ACK (half-open).',
  ESTABLISHED: '3-way handshake complete; bidirectional byte stream is open.',
  FIN_WAIT_1: 'Active closer sent FIN and is waiting for ACK (or peer FIN).',
  FIN_WAIT_2: 'Active closer received ACK of its FIN; waiting for peer FIN.',
  CLOSE_WAIT: 'Passive closer received FIN and ACKed it; waiting for local app to close().',
  LAST_ACK: 'Passive closer sent its own FIN and is waiting for final ACK.',
  TIME_WAIT: 'Active closer waits 2*MSL (typically 60–120s) to absorb delayed segments.',
  CLOSING: 'Simultaneous close: both sides sent FIN before receiving each other’s ACK.',
};

export const WELL_KNOWN_PROTOCOL_FLOWS: readonly ProtocolPortReference[] = [
  {
    id: 'arp',
    protocol: 'ARP',
    layer: 'L2 / L3 Boundary',
    transportAndPorts: 'EtherType 0x0806 (No IP / No Port)',
    rfc: 'RFC 826',
    flowSteps: [
      '1. Host A broadcasts ARP Request (ff:ff:ff:ff:ff:ff): "Who has 192.168.1.1? Tell 192.168.1.10"',
      '2. Target host unicasts ARP Reply: "192.168.1.1 is at 00:1a:2b:3c:4d:5e"',
      '3. Host A caches MAC <-> IPv4 mapping in its ARP table',
    ],
    notes: 'Scoped to the local L2 broadcast domain; routers never forward ARP broadcasts.',
  },
  {
    id: 'dhcp',
    protocol: 'DHCP (DORA)',
    layer: 'L7 over UDP',
    transportAndPorts: 'UDP 67 (Server) / UDP 68 (Client)',
    rfc: 'RFC 2131',
    flowSteps: [
      '1. Discover: Client (0.0.0.0:68) broadcasts to 255.255.255.255:67',
      '2. Offer: Server (:67) proposes IP, mask, gateway, DNS, and lease time',
      '3. Request: Client broadcasts acceptance of offered IP lease',
      '4. Ack: Server commits lease and confirms parameters',
    ],
    notes: 'Uses UDP broadcast (or DHCP relay unicast) because the client does not yet hold an IP.',
  },
  {
    id: 'dns',
    protocol: 'DNS',
    layer: 'L7 over UDP / TCP',
    transportAndPorts: 'UDP 53 (Queries) / TCP 53 (Large / AXFR)',
    rfc: 'RFC 1035 / RFC 7766',
    flowSteps: [
      '1. Client sends DNS Query (Transaction ID, RD=1, QNAME=example.com, QTYPE=A)',
      '2. Resolver checks cache or recurses Root -> TLD -> Authoritative NS',
      '3. Resolver returns DNS Response with Answer RR (e.g. A 93.184.216.34) + TTL',
    ],
    notes: 'Falls back to TCP/53 when TC (Truncated) bit is set or for zone transfers.',
  },
  {
    id: 'icmp',
    protocol: 'ICMPv4',
    layer: 'L3 Control',
    transportAndPorts: 'IP Protocol 1 (No Port)',
    rfc: 'RFC 792',
    flowSteps: [
      '1. Ping: Echo Request (Type 8, Code 0, ID, Seq) -> Echo Reply (Type 0, Code 0)',
      '2. Traceroute: Router TTL=0 -> Time Exceeded (Type 11, Code 0)',
      '3. PMTUD: DF=1 exceeds MTU -> Dest Unreachable / Frag Needed (Type 3, Code 4)',
    ],
    notes: 'Encapsulated directly in IPv4; carries no TCP/UDP port numbers.',
  },
  {
    id: 'http',
    protocol: 'HTTP/1.1',
    layer: 'L7 over TCP',
    transportAndPorts: 'TCP 80 (Plaintext)',
    rfc: 'RFC 9110 / RFC 9112',
    flowSteps: [
      '1. TCP 3-way handshake completes (SYN -> SYN+ACK -> ACK)',
      '2. Client sends plaintext request: GET /index.html HTTP/1.1 + Host header',
      '3. Server responds: HTTP/1.1 200 OK + headers + body',
    ],
    notes: 'Cleartext on wire; inspectable directly in packet captures without TLS keys.',
  },
  {
    id: 'https',
    protocol: 'HTTPS (HTTP over TLS)',
    layer: 'L7 over TLS / TCP',
    transportAndPorts: 'TCP 443',
    rfc: 'RFC 8446 (TLS 1.3)',
    flowSteps: [
      '1. TCP 3-way handshake completes (SYN -> SYN+ACK -> ACK)',
      '2. TLS 1.3 ClientHello (SNI, key_share) -> ServerHello + Certificate + Finished',
      '3. Client Finished -> Encrypted Application Data (HTTP/2 or HTTP/1.1)',
    ],
    notes: 'TLS 1.3 cuts handshake to 1-RTT after TCP setup; SNI stays visible unless ECH is used.',
  },
  {
    id: 'ssh',
    protocol: 'SSHv2',
    layer: 'L7 over TCP',
    transportAndPorts: 'TCP 22',
    rfc: 'RFC 4251–4254',
    flowSteps: [
      '1. TCP 3-way handshake completes',
      '2. Plaintext version banner exchange (SSH-2.0-...)',
      '3. KEXINIT + Diffie-Hellman key exchange -> Host key verification -> User Auth -> Encrypted channel',
    ],
    notes: 'All keystrokes and multiplexed channels are encrypted after NEWKEYS.',
  },
  {
    id: 'ntp',
    protocol: 'NTP',
    layer: 'L7 over UDP',
    transportAndPorts: 'UDP 123',
    rfc: 'RFC 5905',
    flowSteps: [
      '1. Client records originate timestamp t1 and sends NTP request (Mode 3)',
      '2. Server records receive t2 and transmit t3 timestamps in reply (Mode 4)',
      '3. Client records t4; offset = ((t2-t1)+(t3-t4))/2, delay = (t4-t1)-(t3-t2)',
    ],
    notes: 'Stateless single-RTT UDP exchange designed for sub-millisecond clock discipline.',
  },
];

function computeSeqConsumed(flags: readonly TcpSegmentFlag[], payloadBytes: number): number {
  let consumed = payloadBytes;
  if (flags.includes('SYN')) consumed += 1;
  if (flags.includes('FIN')) consumed += 1;
  return consumed;
}

function buildHandshakeDataTeardown(clientIsn: number, serverIsn: number): TcpScenarioDefinition {
  const steps: TcpSimulationStep[] = [];
  let cSeq = clientIsn >>> 0;
  let sSeq = serverIsn >>> 0;

  steps.push({
    stepIndex: 0,
    title: 'Initial Socket State',
    clientStateBefore: 'CLOSED',
    clientStateAfter: 'CLOSED',
    serverStateBefore: 'LISTEN',
    serverStateAfter: 'LISTEN',
    clientNextSeq: cSeq,
    serverNextSeq: sSeq,
    backlogHalfOpenCount: 0,
    packet: null,
    seqAckMathNote: `Client ISN = ${cSeq}, Server ISN = ${sSeq}. No segments transmitted yet.`,
    explanation:
      'Server called bind()+listen() on port 80 and sits in LISTEN. Client prepares connect().',
  });

  // Step 1: SYN
  {
    const flags: TcpSegmentFlag[] = ['SYN'];
    const seq = cSeq;
    const ack = 0;
    const consumed = computeSeqConsumed(flags, 0);
    cSeq = (cSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 1,
      title: '1. Client -> Server: SYN (Active Open)',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'SYN_SENT',
      serverStateBefore: 'LISTEN',
      serverStateAfter: 'LISTEN',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:54321',
        dstLabel: 'Server:80',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0',
      },
      seqAckMathNote: `SYN consumes 1 phantom sequence number: Client Next SEQ = ${seq} + 1 = ${cSeq}.`,
      explanation:
        'Client sends its Initial Sequence Number (ISN) with SYN=1 and transitions CLOSED -> SYN_SENT.',
    });
  }

  // Step 2: SYN+ACK
  {
    const flags: TcpSegmentFlag[] = ['SYN', 'ACK'];
    const seq = sSeq;
    const ack = cSeq;
    const consumed = computeSeqConsumed(flags, 0);
    sSeq = (sSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 2,
      title: '2. Server -> Client: SYN+ACK',
      clientStateBefore: 'SYN_SENT',
      clientStateAfter: 'SYN_SENT',
      serverStateBefore: 'LISTEN',
      serverStateAfter: 'SYN_RECEIVED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 1,
      packet: {
        direction: 'S->C',
        srcLabel: 'Server:80',
        dstLabel: 'Client:54321',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x12',
      },
      seqAckMathNote: `Server ACKs Client SYN (${ack} = ${clientIsn} + 1) and consumes 1 seq for its own SYN: Server Next SEQ = ${seq} + 1 = ${sSeq}.`,
      explanation:
        'Server allocates a half-open TCB in the SYN queue (SYN_RECEIVED) and sends its own ISN + ACK.',
    });
  }

  // Step 3: ACK (Handshake complete)
  {
    const flags: TcpSegmentFlag[] = ['ACK'];
    const seq = cSeq;
    const ack = sSeq;
    const consumed = computeSeqConsumed(flags, 0);
    steps.push({
      stepIndex: 3,
      title: '3. Client -> Server: ACK (Handshake Complete)',
      clientStateBefore: 'SYN_SENT',
      clientStateAfter: 'ESTABLISHED',
      serverStateBefore: 'SYN_RECEIVED',
      serverStateAfter: 'ESTABLISHED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:54321',
        dstLabel: 'Server:80',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x10',
      },
      seqAckMathNote: `Pure ACK consumes 0 sequence numbers. Client SEQ remains ${cSeq}; ACK = ${ack} (${serverIsn} + 1).`,
      explanation:
        'Both endpoints enter ESTABLISHED. Server moves the connection from SYN queue to accept() queue.',
    });
  }

  // Step 4: Client PSH+ACK data
  {
    const flags: TcpSegmentFlag[] = ['PSH', 'ACK'];
    const payloadBytes = 18;
    const seq = cSeq;
    const ack = sSeq;
    const consumed = computeSeqConsumed(flags, payloadBytes);
    cSeq = (cSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 4,
      title: '4. Client -> Server: PSH+ACK (18B Request)',
      clientStateBefore: 'ESTABLISHED',
      clientStateAfter: 'ESTABLISHED',
      serverStateBefore: 'ESTABLISHED',
      serverStateAfter: 'ESTABLISHED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:54321',
        dstLabel: 'Server:80',
        flags,
        seq,
        ack,
        payloadBytes,
        payloadPreview: 'GET / HTTP/1.1\r\n\r\n',
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x18 && tcp.len > 0',
      },
      seqAckMathNote: `Payload of ${payloadBytes} bytes advances Client Next SEQ: ${seq} + ${payloadBytes} = ${cSeq}.`,
      explanation:
        'Client transmits 18 application bytes; PSH asks the receiver stack to deliver data immediately.',
    });
  }

  // Step 5: Server PSH+ACK response
  {
    const flags: TcpSegmentFlag[] = ['PSH', 'ACK'];
    const payloadBytes = 32;
    const seq = sSeq;
    const ack = cSeq;
    const consumed = computeSeqConsumed(flags, payloadBytes);
    sSeq = (sSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 5,
      title: '5. Server -> Client: PSH+ACK (32B Response)',
      clientStateBefore: 'ESTABLISHED',
      clientStateAfter: 'ESTABLISHED',
      serverStateBefore: 'ESTABLISHED',
      serverStateAfter: 'ESTABLISHED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'S->C',
        srcLabel: 'Server:80',
        dstLabel: 'Client:54321',
        flags,
        seq,
        ack,
        payloadBytes,
        payloadPreview: 'HTTP/1.1 200 OK\r\n\r\nHello, world!',
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x18 && tcp.len == 32',
      },
      seqAckMathNote: `Piggybacked ACK = ${ack} acknowledges all 18 client bytes. Server SEQ advances: ${seq} + ${payloadBytes} = ${sSeq}.`,
      explanation:
        'Server acknowledges the request and sends 32 bytes of response data in the same segment.',
    });
  }

  // Step 6: Client ACK for server data
  {
    const flags: TcpSegmentFlag[] = ['ACK'];
    const seq = cSeq;
    const ack = sSeq;
    const consumed = computeSeqConsumed(flags, 0);
    steps.push({
      stepIndex: 6,
      title: '6. Client -> Server: ACK (Data Acknowledged)',
      clientStateBefore: 'ESTABLISHED',
      clientStateAfter: 'ESTABLISHED',
      serverStateBefore: 'ESTABLISHED',
      serverStateAfter: 'ESTABLISHED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:54321',
        dstLabel: 'Server:80',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x10',
      },
      seqAckMathNote: `Client ACK = ${ack} confirms receipt of Server's 32 bytes. Pure ACK consumes 0 seq.`,
      explanation: 'All transmitted application bytes are now acknowledged on both sides.',
    });
  }

  // Step 7: Client FIN+ACK
  {
    const flags: TcpSegmentFlag[] = ['FIN', 'ACK'];
    const seq = cSeq;
    const ack = sSeq;
    const consumed = computeSeqConsumed(flags, 0);
    cSeq = (cSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 7,
      title: '7. Client -> Server: FIN+ACK (Active Close)',
      clientStateBefore: 'ESTABLISHED',
      clientStateAfter: 'FIN_WAIT_1',
      serverStateBefore: 'ESTABLISHED',
      serverStateAfter: 'ESTABLISHED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:54321',
        dstLabel: 'Server:80',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags.fin == 1',
      },
      seqAckMathNote: `FIN consumes 1 sequence number: Client Next SEQ = ${seq} + 1 = ${cSeq}.`,
      explanation:
        'Client calls close() and enters FIN_WAIT_1; it can no longer send data, though it can still receive.',
    });
  }

  // Step 8: Server ACK of Client FIN
  {
    const flags: TcpSegmentFlag[] = ['ACK'];
    const seq = sSeq;
    const ack = cSeq;
    const consumed = computeSeqConsumed(flags, 0);
    steps.push({
      stepIndex: 8,
      title: '8. Server -> Client: ACK (Half-Close)',
      clientStateBefore: 'FIN_WAIT_1',
      clientStateAfter: 'FIN_WAIT_2',
      serverStateBefore: 'ESTABLISHED',
      serverStateAfter: 'CLOSE_WAIT',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'S->C',
        srcLabel: 'Server:80',
        dstLabel: 'Client:54321',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x10',
      },
      seqAckMathNote: `Server ACK = ${ack} (${(cSeq - 1) >>> 0} + 1) confirms Client's FIN. Server SEQ remains ${sSeq}.`,
      explanation:
        'Client moves to FIN_WAIT_2; Server enters CLOSE_WAIT until the server process finishes and calls close().',
    });
  }

  // Step 9: Server FIN+ACK
  {
    const flags: TcpSegmentFlag[] = ['FIN', 'ACK'];
    const seq = sSeq;
    const ack = cSeq;
    const consumed = computeSeqConsumed(flags, 0);
    sSeq = (sSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 9,
      title: '9. Server -> Client: FIN+ACK (Passive Close)',
      clientStateBefore: 'FIN_WAIT_2',
      clientStateAfter: 'FIN_WAIT_2',
      serverStateBefore: 'CLOSE_WAIT',
      serverStateAfter: 'LAST_ACK',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'S->C',
        srcLabel: 'Server:80',
        dstLabel: 'Client:54321',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x11',
      },
      seqAckMathNote: `Server FIN consumes 1 sequence number: Server Next SEQ = ${seq} + 1 = ${sSeq}.`,
      explanation:
        'Server closes its transmit half and enters LAST_ACK awaiting final acknowledgment.',
    });
  }

  // Step 10: Client Final ACK
  {
    const flags: TcpSegmentFlag[] = ['ACK'];
    const seq = cSeq;
    const ack = sSeq;
    const consumed = computeSeqConsumed(flags, 0);
    steps.push({
      stepIndex: 10,
      title: '10. Client -> Server: Final ACK',
      clientStateBefore: 'FIN_WAIT_2',
      clientStateAfter: 'TIME_WAIT',
      serverStateBefore: 'LAST_ACK',
      serverStateAfter: 'CLOSED',
      clientNextSeq: cSeq,
      serverNextSeq: sSeq,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:54321',
        dstLabel: 'Server:80',
        flags,
        seq,
        ack,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags == 0x10',
      },
      seqAckMathNote: `Client ACK = ${ack} (${(sSeq - 1) >>> 0} + 1) confirms Server's FIN.`,
      explanation:
        'Server immediately enters CLOSED. Client enters TIME_WAIT for 2*MSL in case its final ACK was lost and Server retransmits FIN.',
    });
  }

  // Step 11: 2*MSL Expiry
  steps.push({
    stepIndex: 11,
    title: '11. 2*MSL Timer Expires',
    clientStateBefore: 'TIME_WAIT',
    clientStateAfter: 'CLOSED',
    serverStateBefore: 'CLOSED',
    serverStateAfter: 'CLOSED',
    clientNextSeq: cSeq,
    serverNextSeq: sSeq,
    backlogHalfOpenCount: 0,
    packet: null,
    seqAckMathNote: `Final Next SEQ counters: Client = ${cSeq}, Server = ${sSeq}.`,
    explanation:
      'After 2*MSL expires, delayed segments have drained from the network and the Client frees the 4-tuple socket.',
  });

  return {
    id: 'handshake-data-teardown',
    name: 'Normal 3-Way Handshake + Data + 4-Way FIN Teardown',
    rfc: 'RFC 9293',
    summary:
      'Complete lifecycle from CLOSED -> ESTABLISHED -> HTTP byte exchange -> graceful FIN teardown through TIME_WAIT.',
    steps,
  };
}

function buildRstRefusal(clientIsn: number): TcpScenarioDefinition {
  let cSeq = clientIsn >>> 0;
  const steps: TcpSimulationStep[] = [
    {
      stepIndex: 0,
      title: 'Initial State (Closed Target Port)',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'CLOSED',
      serverStateBefore: 'CLOSED',
      serverStateAfter: 'CLOSED',
      clientNextSeq: cSeq,
      serverNextSeq: 0,
      backlogHalfOpenCount: 0,
      packet: null,
      seqAckMathNote: `Client ISN = ${cSeq}; target port 8080 is not listening (CLOSED).`,
      explanation: 'No process is bound to TCP port 8080 on the target host.',
    },
  ];

  // Step 1: Client SYN
  {
    const seq = cSeq;
    const consumed = computeSeqConsumed(['SYN'], 0);
    cSeq = (cSeq + consumed) >>> 0;
    steps.push({
      stepIndex: 1,
      title: '1. Client -> Server: SYN to Closed Port 8080',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'SYN_SENT',
      serverStateBefore: 'CLOSED',
      serverStateAfter: 'CLOSED',
      clientNextSeq: cSeq,
      serverNextSeq: 0,
      backlogHalfOpenCount: 0,
      packet: {
        direction: 'C->S',
        srcLabel: 'Client:55100',
        dstLabel: 'Server:8080',
        flags: ['SYN'],
        seq,
        ack: 0,
        payloadBytes: 0,
        seqConsumed: consumed,
        tsharkFilter: 'tcp.flags.syn == 1 && tcp.dstport == 8080',
      },
      seqAckMathNote: `Client SYN consumes 1 seq number: Client Next SEQ = ${seq} + 1 = ${cSeq}.`,
      explanation: 'Client sends SYN and waits in SYN_SENT.',
    });
  }

  // Step 2: Server RST+ACK
  steps.push({
    stepIndex: 2,
    title: '2. Server -> Client: RST+ACK (Connection Refused)',
    clientStateBefore: 'SYN_SENT',
    clientStateAfter: 'CLOSED',
    serverStateBefore: 'CLOSED',
    serverStateAfter: 'CLOSED',
    clientNextSeq: cSeq,
    serverNextSeq: 0,
    backlogHalfOpenCount: 0,
    packet: {
      direction: 'S->C',
      srcLabel: 'Server:8080',
      dstLabel: 'Client:55100',
      flags: ['RST', 'ACK'],
      seq: 0,
      ack: cSeq,
      payloadBytes: 0,
      seqConsumed: 0,
      tsharkFilter: 'tcp.flags.reset == 1',
    },
    seqAckMathNote: `Per RFC 9293, RST for an incoming SYN carries SEQ = 0 and ACK = incoming SEQ + SEG.LEN = ${clientIsn} + 1 = ${cSeq}.`,
    explanation:
      'OS kernel immediately replies with RST+ACK (0x14). Client aborts SYN_SENT -> CLOSED (ECONNREFUSED). Filter in TShark with tcp.flags.reset == 1.',
  });

  return {
    id: 'rst-refusal',
    name: 'RST Connection Refusal (Closed Port)',
    rfc: 'RFC 9293 §3.5.2',
    summary:
      'Shows how an immediate RST+ACK distinguishes an actively refused closed port from a silently firewalled drop.',
    steps,
  };
}

function buildSynFlood(clientIsn: number, serverIsn: number): TcpScenarioDefinition {
  const cIsn = clientIsn >>> 0;
  const sIsn = serverIsn >>> 0;
  const steps: TcpSimulationStep[] = [
    {
      stepIndex: 0,
      title: 'Server Listening with Limited SYN Backlog',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'CLOSED',
      serverStateBefore: 'LISTEN',
      serverStateAfter: 'LISTEN',
      clientNextSeq: cIsn,
      serverNextSeq: sIsn,
      backlogHalfOpenCount: 0,
      packet: null,
      seqAckMathNote: 'Server SYN queue starts empty (0 half-open TCBs).',
      explanation:
        'A listening socket allocates memory for each incoming SYN in SYN_RECEIVED until the final ACK arrives.',
    },
    {
      stepIndex: 1,
      title: '1. Spoofed SYN #1 -> Server Allocates TCB',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'CLOSED',
      serverStateBefore: 'LISTEN',
      serverStateAfter: 'SYN_RECEIVED',
      clientNextSeq: cIsn,
      serverNextSeq: sIsn,
      backlogHalfOpenCount: 1,
      packet: {
        direction: 'C->S',
        srcLabel: 'Spoofed 198.51.100.11:1024',
        dstLabel: 'Server:443',
        flags: ['SYN'],
        seq: 2000,
        ack: 0,
        payloadBytes: 0,
        seqConsumed: 1,
        tsharkFilter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0',
      },
      seqAckMathNote: 'Spoofed SYN SEQ = 2000; expected ACK from spoofed IP would be 2001.',
      explanation:
        'Attacker uses unreachable/spoofed source IP. Server transitions that tuple to SYN_RECEIVED (backlog = 1).',
    },
    {
      stepIndex: 2,
      title: '2. Server -> Spoofed IP: SYN+ACK (Lost / Unanswered)',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'CLOSED',
      serverStateBefore: 'SYN_RECEIVED',
      serverStateAfter: 'SYN_RECEIVED',
      clientNextSeq: cIsn,
      serverNextSeq: (sIsn + 1) >>> 0,
      backlogHalfOpenCount: 1,
      packet: {
        direction: 'S->C',
        srcLabel: 'Server:443',
        dstLabel: 'Spoofed 198.51.100.11:1024',
        flags: ['SYN', 'ACK'],
        seq: sIsn,
        ack: 2001,
        payloadBytes: 0,
        seqConsumed: 1,
        tsharkFilter: 'tcp.flags == 0x12',
      },
      seqAckMathNote: `Server SYN+ACK uses SEQ=${sIsn}, ACK=2001. Final ACK never arrives, so TCB lingers in SYN_RECEIVED.`,
      explanation:
        'Spoofed host never completes the 3rd step; Server holds the TCB and retries SYN+ACK with exponential backoff.',
    },
    {
      stepIndex: 3,
      title: '3. Burst of Spoofed SYNs Fills SYN Queue',
      clientStateBefore: 'CLOSED',
      clientStateAfter: 'CLOSED',
      serverStateBefore: 'SYN_RECEIVED',
      serverStateAfter: 'SYN_RECEIVED',
      clientNextSeq: cIsn,
      serverNextSeq: (sIsn + 1) >>> 0,
      backlogHalfOpenCount: 128,
      packet: {
        direction: 'C->S',
        srcLabel: 'Spoofed Botnet (x127)',
        dstLabel: 'Server:443',
        flags: ['SYN'],
        seq: 9000,
        ack: 0,
        payloadBytes: 0,
        seqConsumed: 1,
        tsharkFilter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0',
      },
      seqAckMathNote:
        '128/128 half-open slots occupied in SYN_RECEIVED; zero ESTABLISHED completions.',
      explanation:
        'Without SYN cookies (RFC 4987), legitimate new SYNs are dropped once the SYN backlog saturates.',
    },
    {
      stepIndex: 4,
      title: '4. Legitimate Client vs SYN Cookies Mitigation',
      clientStateBefore: 'SYN_SENT',
      clientStateAfter: 'ESTABLISHED',
      serverStateBefore: 'SYN_RECEIVED',
      serverStateAfter: 'ESTABLISHED',
      clientNextSeq: (cIsn + 1) >>> 0,
      serverNextSeq: (sIsn + 1001) >>> 0,
      backlogHalfOpenCount: 128,
      packet: {
        direction: 'C->S',
        srcLabel: 'Legit Client:54321',
        dstLabel: 'Server:443',
        flags: ['ACK'],
        seq: (cIsn + 1) >>> 0,
        ack: (sIsn + 1001) >>> 0,
        payloadBytes: 0,
        seqConsumed: 0,
        tsharkFilter: 'tcp.flags == 0x10',
      },
      seqAckMathNote: `With SYN cookies, Server encodes state into its ISN (${(sIsn + 1000) >>> 0}) without storing a half-open TCB, verifying ACK = ${(sIsn + 1001) >>> 0} on step 3.`,
      explanation:
        'SYN cookies allow legitimate clients to reach ESTABLISHED even while spoofed SYNs flood the port.',
    },
  ];

  return {
    id: 'syn-flood',
    name: 'Half-Open SYN_RECEIVED Flood Contrast',
    rfc: 'RFC 4987',
    summary:
      'Contrasts half-open SYN_RECEIVED resource exhaustion from unacknowledged SYNs against stateless SYN cookie verification.',
    steps,
  };
}

/**
 * Generates a deterministic TCP FSM simulation trace for the chosen scenario.
 */
export function simulateTcpScenario(
  scenarioId: TcpScenarioId,
  options: TcpSimulationOptions = {},
): TcpScenarioDefinition {
  const clientIsn = options.clientIsn ?? 1000;
  const serverIsn = options.serverIsn ?? 5000;

  if (
    !Number.isInteger(clientIsn) ||
    clientIsn < 0 ||
    !Number.isInteger(serverIsn) ||
    serverIsn < 0
  ) {
    throw new RangeError('Initial sequence numbers must be non-negative integers.');
  }

  switch (scenarioId) {
    case 'handshake-data-teardown':
      return buildHandshakeDataTeardown(clientIsn, serverIsn);
    case 'rst-refusal':
      return buildRstRefusal(clientIsn);
    case 'syn-flood':
      return buildSynFlood(clientIsn, serverIsn);
  }
}
