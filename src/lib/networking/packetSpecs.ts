export type ProtocolId = 'ethernet' | 'ethernet_8021q' | 'arp' | 'ipv4' | 'tcp' | 'udp' | 'icmpv4';

export type OsiLayer = 'L2' | 'L2 / L3 Boundary' | 'L3' | 'L4' | 'L7';

export interface PacketFieldSpec {
  id: string;
  name: string;
  shortName: string;
  byteOffset: number;
  bitOffset: number;
  bitWidth: number;
  rfc: string;
  description: string;
  sampleMeaning: string;
}

export interface ProtocolHeaderSpec {
  id: ProtocolId;
  name: string;
  layer: OsiLayer;
  headerBytes: number;
  wordWidthBits: 16 | 32;
  rfc: string;
  summary: string;
  fields: readonly PacketFieldSpec[];
  sampleBytes: readonly number[];
}

export interface EncapsulationLayer {
  layer: OsiLayer;
  protocol: string;
  protocolId?: ProtocolId;
  sizeBytes: number;
  role: string;
  pduName: string;
}

export type TcpFlagName = 'CWR' | 'ECE' | 'URG' | 'ACK' | 'PSH' | 'RST' | 'SYN' | 'FIN';

export interface TcpFlagDefinition {
  name: TcpFlagName;
  bitIndex: number;
  mask: number;
  rfc: string;
  summary: string;
}

export interface TcpFlagsResult {
  byteValue: number;
  hex: string;
  binary: string;
  activeFlags: TcpFlagName[];
  presetLabel: string;
  tsharkFilterHint: string;
}

export interface Ipv4FlagsInput {
  reserved?: boolean;
  df: boolean;
  mf: boolean;
  byteOffset: number;
}

export interface Ipv4FlagsResult {
  reserved: boolean;
  df: boolean;
  mf: boolean;
  flagsBits3: string;
  fragOffsetUnits: number;
  byteOffset: number;
  word16: number;
  word16Hex: string;
  word16Binary: string;
  tsharkFilterHint: string;
}

export interface ExtractedFieldBits {
  hex: string;
  binary: string;
  decimal: string;
}

export const ETHERNET_II_SPEC: ProtocolHeaderSpec = {
  id: 'ethernet',
  name: 'Ethernet II (DIX)',
  layer: 'L2',
  headerBytes: 14,
  wordWidthBits: 32,
  rfc: 'RFC 894 / IEEE 802.3',
  summary:
    'Layer 2 framing header carrying source/destination MAC addresses and an EtherType payload identifier (4-byte FCS trailer omitted).',
  fields: [
    {
      id: 'eth-dst',
      name: 'Destination MAC',
      shortName: 'Dst MAC',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 48,
      rfc: 'IEEE 802.3',
      description:
        '48-bit hardware address of the next-hop receiver (or ff:ff:ff:ff:ff:ff broadcast).',
      sampleMeaning: '00:1a:2b:3c:4d:5e (Next-hop gateway)',
    },
    {
      id: 'eth-src',
      name: 'Source MAC',
      shortName: 'Src MAC',
      byteOffset: 6,
      bitOffset: 48,
      bitWidth: 48,
      rfc: 'IEEE 802.3',
      description: '48-bit hardware address of the transmitting NIC.',
      sampleMeaning: '02:42:ac:11:00:02 (Client NIC)',
    },
    {
      id: 'eth-type',
      name: 'EtherType',
      shortName: 'EtherType',
      byteOffset: 12,
      bitOffset: 96,
      bitWidth: 16,
      rfc: 'IEEE 802.3 / RFC 894',
      description:
        'Identifies the encapsulated Layer 3 protocol (0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6, 0x8100 802.1Q).',
      sampleMeaning: '0x0800 (IPv4)',
    },
  ],
  sampleBytes: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x02, 0x42, 0xac, 0x11, 0x00, 0x02, 0x08, 0x00],
};

export const ETHERNET_8021Q_SPEC: ProtocolHeaderSpec = {
  id: 'ethernet_8021q',
  name: 'Ethernet II + IEEE 802.1Q Tag',
  layer: 'L2',
  headerBytes: 18,
  wordWidthBits: 32,
  rfc: 'IEEE 802.1Q / IEEE 802.3',
  summary:
    'Inserts a 4-byte VLAN tag (TPID 0x8100 + 3-bit PCP + 1-bit DEI + 12-bit VID) immediately after Source MAC.',
  fields: [
    {
      id: 'ethq-dst',
      name: 'Destination MAC',
      shortName: 'Dst MAC',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 48,
      rfc: 'IEEE 802.3',
      description: '48-bit destination MAC address on the trunk link.',
      sampleMeaning: '00:1a:2b:3c:4d:5e',
    },
    {
      id: 'ethq-src',
      name: 'Source MAC',
      shortName: 'Src MAC',
      byteOffset: 6,
      bitOffset: 48,
      bitWidth: 48,
      rfc: 'IEEE 802.3',
      description: '48-bit source MAC address.',
      sampleMeaning: '02:42:ac:11:00:02',
    },
    {
      id: 'ethq-tpid',
      name: 'TPID (Tag Protocol Identifier)',
      shortName: 'TPID',
      byteOffset: 12,
      bitOffset: 96,
      bitWidth: 16,
      rfc: 'IEEE 802.1Q',
      description:
        'Fixed value 0x8100 signaling that a 16-bit Tag Control Information (TCI) field follows.',
      sampleMeaning: '0x8100 (802.1Q Tagged Frame)',
    },
    {
      id: 'ethq-pcp',
      name: 'PCP (Priority Code Point)',
      shortName: 'PCP',
      byteOffset: 14,
      bitOffset: 112,
      bitWidth: 3,
      rfc: 'IEEE 802.1p / 802.1Q',
      description:
        '3-bit Class of Service priority (0 = Best Effort, 5 = Voice, 7 = Network Control).',
      sampleMeaning: '3 (Critical Applications)',
    },
    {
      id: 'ethq-dei',
      name: 'DEI (Drop Eligible Indicator)',
      shortName: 'DEI',
      byteOffset: 14,
      bitOffset: 115,
      bitWidth: 1,
      rfc: 'IEEE 802.1Q',
      description:
        '1-bit indicator (formerly CFI) allowing frame drop under congestion when set to 1.',
      sampleMeaning: '0 (Not drop-eligible)',
    },
    {
      id: 'ethq-vid',
      name: 'VID (VLAN Identifier)',
      shortName: 'VID',
      byteOffset: 14,
      bitOffset: 116,
      bitWidth: 12,
      rfc: 'IEEE 802.1Q',
      description: '12-bit VLAN ID (usable 1–4094; 0 = priority-tagged only, 4095 = reserved).',
      sampleMeaning: '100 (0x064, VLAN 100)',
    },
    {
      id: 'ethq-type',
      name: 'Inner EtherType',
      shortName: 'EtherType',
      byteOffset: 16,
      bitOffset: 128,
      bitWidth: 16,
      rfc: 'IEEE 802.3',
      description: 'Encapsulated protocol EtherType following the 4-byte 802.1Q tag.',
      sampleMeaning: '0x0800 (IPv4)',
    },
  ],
  sampleBytes: [
    0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x02, 0x42, 0xac, 0x11, 0x00, 0x02, 0x81, 0x00, 0x60, 0x64,
    0x08, 0x00,
  ],
};

export const ARP_SPEC: ProtocolHeaderSpec = {
  id: 'arp',
  name: 'ARP (Address Resolution Protocol)',
  layer: 'L2 / L3 Boundary',
  headerBytes: 28,
  wordWidthBits: 32,
  rfc: 'RFC 826',
  summary:
    '28-byte packet over Ethernet/IPv4 resolving a 32-bit IPv4 protocol address to a 48-bit MAC hardware address.',
  fields: [
    {
      id: 'arp-htype',
      name: 'Hardware Type (HTYPE)',
      shortName: 'HTYPE',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 16,
      rfc: 'RFC 826',
      description: 'Link-layer protocol type (1 = Ethernet).',
      sampleMeaning: '1 (Ethernet)',
    },
    {
      id: 'arp-ptype',
      name: 'Protocol Type (PTYPE)',
      shortName: 'PTYPE',
      byteOffset: 2,
      bitOffset: 16,
      bitWidth: 16,
      rfc: 'RFC 826',
      description: 'Network-layer protocol type using EtherType numbering (0x0800 = IPv4).',
      sampleMeaning: '0x0800 (IPv4)',
    },
    {
      id: 'arp-hlen',
      name: 'Hardware Length (HLEN)',
      shortName: 'HLEN',
      byteOffset: 4,
      bitOffset: 32,
      bitWidth: 8,
      rfc: 'RFC 826',
      description: 'Length in bytes of each hardware address (6 for Ethernet MAC).',
      sampleMeaning: '6 bytes',
    },
    {
      id: 'arp-plen',
      name: 'Protocol Length (PLEN)',
      shortName: 'PLEN',
      byteOffset: 5,
      bitOffset: 40,
      bitWidth: 8,
      rfc: 'RFC 826',
      description: 'Length in bytes of each protocol address (4 for IPv4).',
      sampleMeaning: '4 bytes',
    },
    {
      id: 'arp-oper',
      name: 'Operation (OPER)',
      shortName: 'OPER',
      byteOffset: 6,
      bitOffset: 48,
      bitWidth: 16,
      rfc: 'RFC 826',
      description: 'ARP operation code: 1 = Request, 2 = Reply.',
      sampleMeaning: '1 (ARP Request)',
    },
    {
      id: 'arp-sha',
      name: 'Sender Hardware Address (SHA)',
      shortName: 'SHA',
      byteOffset: 8,
      bitOffset: 64,
      bitWidth: 48,
      rfc: 'RFC 826',
      description: 'MAC address of the sender initiating the ARP request or reply.',
      sampleMeaning: '02:42:ac:11:00:02',
    },
    {
      id: 'arp-spa',
      name: 'Sender Protocol Address (SPA)',
      shortName: 'SPA',
      byteOffset: 14,
      bitOffset: 112,
      bitWidth: 32,
      rfc: 'RFC 826',
      description: 'IPv4 address of the sender.',
      sampleMeaning: '192.168.1.10',
    },
    {
      id: 'arp-tha',
      name: 'Target Hardware Address (THA)',
      shortName: 'THA',
      byteOffset: 18,
      bitOffset: 144,
      bitWidth: 48,
      rfc: 'RFC 826',
      description: 'Target MAC address (00:00:00:00:00:00 in an ARP Request).',
      sampleMeaning: '00:00:00:00:00:00 (Unknown in request)',
    },
    {
      id: 'arp-tpa',
      name: 'Target Protocol Address (TPA)',
      shortName: 'TPA',
      byteOffset: 24,
      bitOffset: 192,
      bitWidth: 32,
      rfc: 'RFC 826',
      description: 'IPv4 address being resolved.',
      sampleMeaning: '192.168.1.1',
    },
  ],
  sampleBytes: [
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x42, 0xac, 0x11, 0x00, 0x02, 0xc0, 0xa8,
    0x01, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01,
  ],
};

export const IPV4_SPEC: ProtocolHeaderSpec = {
  id: 'ipv4',
  name: 'IPv4 Base Header',
  layer: 'L3',
  headerBytes: 20,
  wordWidthBits: 32,
  rfc: 'RFC 791 / RFC 2474 / RFC 3168',
  summary:
    '20-byte minimum Layer 3 header (IHL = 5) providing logical addressing, TTL hop limiting, fragmentation control, and upper-layer protocol demultiplexing.',
  fields: [
    {
      id: 'ip-ver',
      name: 'Version',
      shortName: 'Ver',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 4,
      rfc: 'RFC 791',
      description: 'IP version number (always 4 for IPv4).',
      sampleMeaning: '4 (IPv4)',
    },
    {
      id: 'ip-ihl',
      name: 'Internet Header Length (IHL)',
      shortName: 'IHL',
      byteOffset: 0,
      bitOffset: 4,
      bitWidth: 4,
      rfc: 'RFC 791',
      description: 'Header length in 32-bit words; minimum 5 (20 bytes), maximum 15 (60 bytes).',
      sampleMeaning: '5 (20 bytes, no options)',
    },
    {
      id: 'ip-dscp',
      name: 'DSCP (Differentiated Services Code Point)',
      shortName: 'DSCP',
      byteOffset: 1,
      bitOffset: 8,
      bitWidth: 6,
      rfc: 'RFC 2474',
      description: '6-bit QoS traffic class selector (replaces legacy ToS precedence).',
      sampleMeaning: '0 (Best Effort / CS0)',
    },
    {
      id: 'ip-ecn',
      name: 'ECN (Explicit Congestion Notification)',
      shortName: 'ECN',
      byteOffset: 1,
      bitOffset: 14,
      bitWidth: 2,
      rfc: 'RFC 3168',
      description: '2-bit end-to-end congestion signaling (00 Non-ECT, 01/10 ECT, 11 CE).',
      sampleMeaning: '0 (Not-ECT)',
    },
    {
      id: 'ip-len',
      name: 'Total Length',
      shortName: 'Total Len',
      byteOffset: 2,
      bitOffset: 16,
      bitWidth: 16,
      rfc: 'RFC 791',
      description: 'Total IPv4 datagram length in bytes (header + payload), up to 65,535 bytes.',
      sampleMeaning: '60 bytes (20B IP + 40B TCP)',
    },
    {
      id: 'ip-id',
      name: 'Identification',
      shortName: 'Ident',
      byteOffset: 4,
      bitOffset: 32,
      bitWidth: 16,
      rfc: 'RFC 791',
      description:
        'Datagram identifier used to group IPv4 fragments belonging to the same original packet.',
      sampleMeaning: '0x1c46 (7238)',
    },
    {
      id: 'ip-flags',
      name: 'Flags [Reserved, DF, MF]',
      shortName: 'Flags',
      byteOffset: 6,
      bitOffset: 48,
      bitWidth: 3,
      rfc: 'RFC 791',
      description: 'Bit 0 Reserved (0), Bit 1 DF (Don’t Fragment), Bit 2 MF (More Fragments).',
      sampleMeaning: '010 (DF=1, MF=0)',
    },
    {
      id: 'ip-frag',
      name: 'Fragment Offset',
      shortName: 'Frag Offset',
      byteOffset: 6,
      bitOffset: 51,
      bitWidth: 13,
      rfc: 'RFC 791',
      description:
        'Offset of this fragment relative to the original payload, measured in 8-byte units.',
      sampleMeaning: '0 (0 bytes)',
    },
    {
      id: 'ip-ttl',
      name: 'Time to Live (TTL)',
      shortName: 'TTL',
      byteOffset: 8,
      bitOffset: 64,
      bitWidth: 8,
      rfc: 'RFC 791',
      description:
        'Maximum remaining router hops; decremented by 1 at each Layer 3 hop (dropped at 0).',
      sampleMeaning: '64 hops',
    },
    {
      id: 'ip-proto',
      name: 'Protocol',
      shortName: 'Proto',
      byteOffset: 9,
      bitOffset: 72,
      bitWidth: 8,
      rfc: 'RFC 791 / IANA',
      description: 'Upper-layer protocol number (1 ICMP, 6 TCP, 17 UDP, 47 GRE, 89 OSPF).',
      sampleMeaning: '6 (TCP)',
    },
    {
      id: 'ip-csum',
      name: 'Header Checksum',
      shortName: 'Checksum',
      byteOffset: 10,
      bitOffset: 80,
      bitWidth: 16,
      rfc: 'RFC 791',
      description:
        '16-bit ones’-complement checksum covering only the IPv4 header (recomputed per hop as TTL changes).',
      sampleMeaning: '0x26e9',
    },
    {
      id: 'ip-src',
      name: 'Source IP Address',
      shortName: 'Src IP',
      byteOffset: 12,
      bitOffset: 96,
      bitWidth: 32,
      rfc: 'RFC 791',
      description: '32-bit IPv4 address of the packet originator (may be translated by NAT).',
      sampleMeaning: '192.168.1.10',
    },
    {
      id: 'ip-dst',
      name: 'Destination IP Address',
      shortName: 'Dst IP',
      byteOffset: 16,
      bitOffset: 128,
      bitWidth: 32,
      rfc: 'RFC 791',
      description: '32-bit IPv4 address of the intended recipient.',
      sampleMeaning: '93.184.216.34',
    },
  ],
  sampleBytes: [
    0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x26, 0xe9, 0xc0, 0xa8, 0x01, 0x0a,
    0x5d, 0xb8, 0xd8, 0x22,
  ],
};

export const TCP_SPEC: ProtocolHeaderSpec = {
  id: 'tcp',
  name: 'TCP Base Header',
  layer: 'L4',
  headerBytes: 20,
  wordWidthBits: 32,
  rfc: 'RFC 9293 (updates RFC 793 / 3168)',
  summary:
    '20-byte minimum Layer 4 header providing connection-oriented reliable byte streams, flow control, and stateful flags.',
  fields: [
    {
      id: 'tcp-sport',
      name: 'Source Port',
      shortName: 'Src Port',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 16,
      rfc: 'RFC 9293',
      description: '16-bit sending port (typically ephemeral 49152–65535 on clients).',
      sampleMeaning: '54321',
    },
    {
      id: 'tcp-dport',
      name: 'Destination Port',
      shortName: 'Dst Port',
      byteOffset: 2,
      bitOffset: 16,
      bitWidth: 16,
      rfc: 'RFC 9293',
      description: '16-bit receiving service port (e.g. 80 HTTP, 443 HTTPS, 22 SSH).',
      sampleMeaning: '443 (HTTPS)',
    },
    {
      id: 'tcp-seq',
      name: 'Sequence Number',
      shortName: 'Seq Num',
      byteOffset: 4,
      bitOffset: 32,
      bitWidth: 32,
      rfc: 'RFC 9293',
      description:
        '32-bit byte-stream sequence number of the first payload byte (or ISN when SYN=1).',
      sampleMeaning: '0x000003e8 (1000)',
    },
    {
      id: 'tcp-ack',
      name: 'Acknowledgment Number',
      shortName: 'Ack Num',
      byteOffset: 8,
      bitOffset: 64,
      bitWidth: 32,
      rfc: 'RFC 9293',
      description: 'Next sequence number expected from peer (valid when ACK flag = 1).',
      sampleMeaning: '0x00000000 (0 in initial SYN)',
    },
    {
      id: 'tcp-doff',
      name: 'Data Offset',
      shortName: 'Offset',
      byteOffset: 12,
      bitOffset: 96,
      bitWidth: 4,
      rfc: 'RFC 9293',
      description:
        'TCP header length in 32-bit words (5 = 20 bytes base; up to 15 = 60 bytes with options).',
      sampleMeaning: '5 (20 bytes)',
    },
    {
      id: 'tcp-res',
      name: 'Reserved',
      shortName: 'Res',
      byteOffset: 12,
      bitOffset: 100,
      bitWidth: 4,
      rfc: 'RFC 9293',
      description: '4 reserved bits set to 0 by sender.',
      sampleMeaning: '0000 (0)',
    },
    {
      id: 'tcp-flags',
      name: 'Control Bits [CWR, ECE, URG, ACK, PSH, RST, SYN, FIN]',
      shortName: 'Control Bits',
      byteOffset: 13,
      bitOffset: 104,
      bitWidth: 8,
      rfc: 'RFC 9293 / RFC 3168',
      description:
        '8 single-bit control flags governing connection setup, teardown, urgent data, and ECN.',
      sampleMeaning: '0x02 (SYN)',
    },
    {
      id: 'tcp-win',
      name: 'Window Size',
      shortName: 'Window',
      byteOffset: 14,
      bitOffset: 112,
      bitWidth: 16,
      rfc: 'RFC 9293',
      description:
        'Receive buffer space advertised by sender (scaled by Window Scale option if negotiated).',
      sampleMeaning: '64240 bytes',
    },
    {
      id: 'tcp-csum',
      name: 'Checksum',
      shortName: 'Checksum',
      byteOffset: 16,
      bitOffset: 128,
      bitWidth: 16,
      rfc: 'RFC 9293',
      description: '16-bit checksum covering IP pseudo-header + TCP header + TCP payload.',
      sampleMeaning: '0x9a12',
    },
    {
      id: 'tcp-urg',
      name: 'Urgent Pointer',
      shortName: 'Urgent Ptr',
      byteOffset: 18,
      bitOffset: 144,
      bitWidth: 16,
      rfc: 'RFC 9293',
      description:
        'Offset from sequence number indicating end of urgent data (only valid when URG=1).',
      sampleMeaning: '0',
    },
  ],
  sampleBytes: [
    0xd4, 0x31, 0x01, 0xbb, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0,
    0x9a, 0x12, 0x00, 0x00,
  ],
};

export const UDP_SPEC: ProtocolHeaderSpec = {
  id: 'udp',
  name: 'UDP Header',
  layer: 'L4',
  headerBytes: 8,
  wordWidthBits: 32,
  rfc: 'RFC 768',
  summary:
    'Lightweight, stateless 8-byte datagram header with no handshake, retransmissions, or ordering guarantees.',
  fields: [
    {
      id: 'udp-sport',
      name: 'Source Port',
      shortName: 'Src Port',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 16,
      rfc: 'RFC 768',
      description: '16-bit sending port (optional; 0 if no reply port is needed).',
      sampleMeaning: '51820',
    },
    {
      id: 'udp-dport',
      name: 'Destination Port',
      shortName: 'Dst Port',
      byteOffset: 2,
      bitOffset: 16,
      bitWidth: 16,
      rfc: 'RFC 768',
      description: '16-bit destination service port (e.g. 53 DNS, 67 DHCP, 123 NTP).',
      sampleMeaning: '53 (DNS)',
    },
    {
      id: 'udp-len',
      name: 'Length',
      shortName: 'Length',
      byteOffset: 4,
      bitOffset: 32,
      bitWidth: 16,
      rfc: 'RFC 768',
      description: 'Length in bytes of UDP header (8B) plus UDP payload (minimum 8).',
      sampleMeaning: '42 bytes (8B header + 34B DNS query)',
    },
    {
      id: 'udp-csum',
      name: 'Checksum',
      shortName: 'Checksum',
      byteOffset: 6,
      bitOffset: 48,
      bitWidth: 16,
      rfc: 'RFC 768',
      description:
        '16-bit checksum over IP pseudo-header, UDP header, and payload (optional in IPv4, mandatory in IPv6).',
      sampleMeaning: '0x4c19',
    },
  ],
  sampleBytes: [0xca, 0x6c, 0x00, 0x35, 0x00, 0x2a, 0x4c, 0x19],
};

export const ICMPV4_SPEC: ProtocolHeaderSpec = {
  id: 'icmpv4',
  name: 'ICMPv4 Base Header',
  layer: 'L3',
  headerBytes: 8,
  wordWidthBits: 32,
  rfc: 'RFC 792',
  summary:
    '8-byte control and diagnostic header encapsulated directly inside IPv4 (Protocol 1) for ping and error reporting.',
  fields: [
    {
      id: 'icmp-type',
      name: 'Type',
      shortName: 'Type',
      byteOffset: 0,
      bitOffset: 0,
      bitWidth: 8,
      rfc: 'RFC 792',
      description:
        'Message category (8 = Echo Request, 0 = Echo Reply, 3 = Dest Unreachable, 11 = Time Exceeded).',
      sampleMeaning: '8 (Echo Request)',
    },
    {
      id: 'icmp-code',
      name: 'Code',
      shortName: 'Code',
      byteOffset: 1,
      bitOffset: 8,
      bitWidth: 8,
      rfc: 'RFC 792',
      description:
        'Subtype qualifying the Type (e.g. Type 3 Code 4 = Fragmentation Needed and DF Set).',
      sampleMeaning: '0',
    },
    {
      id: 'icmp-csum',
      name: 'Checksum',
      shortName: 'Checksum',
      byteOffset: 2,
      bitOffset: 16,
      bitWidth: 16,
      rfc: 'RFC 792',
      description: '16-bit ones’-complement checksum over the entire ICMP message.',
      sampleMeaning: '0x4d5a',
    },
    {
      id: 'icmp-rest',
      name: 'Rest of Header (Type-Specific)',
      shortName: 'Rest of Header',
      byteOffset: 4,
      bitOffset: 32,
      bitWidth: 32,
      rfc: 'RFC 792',
      description:
        'For Echo Request/Reply: 16-bit Identifier + 16-bit Sequence Number; for Type 3 Code 4: Unused + Next-Hop MTU.',
      sampleMeaning: 'ID 0x0001, Seq 0x0001',
    },
  ],
  sampleBytes: [0x08, 0x00, 0x4d, 0x5a, 0x00, 0x01, 0x00, 0x01],
};

export const PROTOCOL_SPECS: Record<ProtocolId, ProtocolHeaderSpec> = {
  ethernet: ETHERNET_II_SPEC,
  ethernet_8021q: ETHERNET_8021Q_SPEC,
  arp: ARP_SPEC,
  ipv4: IPV4_SPEC,
  tcp: TCP_SPEC,
  udp: UDP_SPEC,
  icmpv4: ICMPV4_SPEC,
};

export const ENCAPSULATION_STACK: readonly EncapsulationLayer[] = [
  {
    layer: 'L7',
    protocol: 'HTTP / TLS / DNS Payload',
    sizeBytes: 64,
    role: 'Application message bytes passed to the transport socket',
    pduName: 'Data / Message',
  },
  {
    layer: 'L4',
    protocol: 'TCP (20B) or UDP (8B)',
    protocolId: 'tcp',
    sizeBytes: 20,
    role: 'Adds source/destination ports and reliability (TCP) or stateless framing (UDP)',
    pduName: 'Segment (TCP) / Datagram (UDP)',
  },
  {
    layer: 'L3',
    protocol: 'IPv4 (20B)',
    protocolId: 'ipv4',
    sizeBytes: 20,
    role: 'Adds logical source/destination IP addresses, TTL, and Protocol number',
    pduName: 'Packet',
  },
  {
    layer: 'L2',
    protocol: 'Ethernet II (14B) + Optional 802.1Q (4B)',
    protocolId: 'ethernet',
    sizeBytes: 14,
    role: 'Adds hop-by-hop MAC addresses and EtherType (plus 4B FCS trailer on wire)',
    pduName: 'Frame',
  },
];

export const TCP_CONTROL_FLAGS: readonly TcpFlagDefinition[] = [
  {
    name: 'CWR',
    bitIndex: 0,
    mask: 0x80,
    rfc: 'RFC 3168',
    summary: 'Congestion Window Reduced — sender acknowledges ECE congestion signal.',
  },
  {
    name: 'ECE',
    bitIndex: 1,
    mask: 0x40,
    rfc: 'RFC 3168',
    summary: 'ECN-Echo — notifies peer that IP CE congestion mark was observed.',
  },
  {
    name: 'URG',
    bitIndex: 2,
    mask: 0x20,
    rfc: 'RFC 9293',
    summary: 'Urgent Pointer field is significant.',
  },
  {
    name: 'ACK',
    bitIndex: 3,
    mask: 0x10,
    rfc: 'RFC 9293',
    summary: 'Acknowledgment field is significant (set on all segments after initial SYN).',
  },
  {
    name: 'PSH',
    bitIndex: 4,
    mask: 0x08,
    rfc: 'RFC 9293',
    summary: 'Push — deliver buffered data immediately to the receiving application.',
  },
  {
    name: 'RST',
    bitIndex: 5,
    mask: 0x04,
    rfc: 'RFC 9293',
    summary: 'Reset — abruptly aborts connection or refuses connection to a closed port.',
  },
  {
    name: 'SYN',
    bitIndex: 6,
    mask: 0x02,
    rfc: 'RFC 9293',
    summary: 'Synchronize — initiates connection and synchronizes Initial Sequence Number (ISN).',
  },
  {
    name: 'FIN',
    bitIndex: 7,
    mask: 0x01,
    rfc: 'RFC 9293',
    summary: 'Finish — sender has no more data to transmit (graceful half-close).',
  },
];

const TCP_PRESET_NAMES = new Map<number, string>([
  [0x00, 'NULL (No flags set)'],
  [0x02, 'SYN (Connection Initiation)'],
  [0x12, 'SYN+ACK (Handshake Reply)'],
  [0x10, 'ACK (Acknowledgment)'],
  [0x18, 'PSH+ACK (Data Push)'],
  [0x11, 'FIN+ACK (Graceful Teardown)'],
  [0x01, 'FIN (Finish)'],
  [0x04, 'RST (Connection Reset)'],
  [0x14, 'RST+ACK (Refusal / Abort)'],
  [0x29, 'Xmas Tree (FIN+PSH+URG)'],
]);

/**
 * Encodes a set of TCP control flag names into the 8-bit Flags byte, hex representation,
 * binary string, and a TShark 4.6.4-compatible display filter hint.
 */
export function encodeTcpControlFlags(activeFlags: readonly TcpFlagName[]): TcpFlagsResult {
  const activeSet = new Set<TcpFlagName>(activeFlags);
  let byteValue = 0;
  const orderedActive: TcpFlagName[] = [];

  for (const flag of TCP_CONTROL_FLAGS) {
    if (activeSet.has(flag.name)) {
      byteValue |= flag.mask;
      orderedActive.push(flag.name);
    }
  }

  return decodeTcpControlFlags(byteValue, orderedActive);
}

const TSHARK_TCP_FLAG_FIELDS: Record<TcpFlagName, string> = {
  CWR: 'cwr',
  ECE: 'ece',
  URG: 'urg',
  ACK: 'ack',
  PSH: 'push',
  RST: 'reset',
  SYN: 'syn',
  FIN: 'fin',
};

/**
 * Decodes an 8-bit TCP flags integer (0–255) into individual flags and filter expressions.
 */
export function decodeTcpControlFlags(
  rawByteValue: number,
  precomputedActive?: TcpFlagName[],
): TcpFlagsResult {
  if (!Number.isInteger(rawByteValue) || rawByteValue < 0 || rawByteValue > 0xff) {
    throw new RangeError(`TCP flags byte must be an integer 0..255, received ${rawByteValue}`);
  }

  const activeFlags =
    precomputedActive ??
    TCP_CONTROL_FLAGS.filter((f) => (rawByteValue & f.mask) !== 0).map((f) => f.name);

  const hex = `0x${rawByteValue.toString(16).padStart(2, '0')}`;
  const binary = rawByteValue.toString(2).padStart(8, '0');
  const presetLabel =
    TCP_PRESET_NAMES.get(rawByteValue) ?? (activeFlags.length > 0 ? activeFlags.join('+') : 'NULL');

  let tsharkFilterHint = `tcp.flags == ${hex}`;
  if (activeFlags.includes('RST')) {
    tsharkFilterHint = `tcp.flags == ${hex} && tcp.flags.reset == 1`;
  } else if (activeFlags.length > 0) {
    const firstField = TSHARK_TCP_FLAG_FIELDS[activeFlags[0]];
    tsharkFilterHint = `tcp.flags == ${hex} (or tcp.flags.${firstField} == 1)`;
  }

  return {
    byteValue: rawByteValue,
    hex,
    binary,
    activeFlags,
    presetLabel,
    tsharkFilterHint,
  };
}

/**
 * Computes the 16-bit IPv4 Flags (3 bits) + Fragment Offset (13 bits) header word.
 * Note: byteOffset must be a multiple of 8 bytes between 0 and 65528.
 */
export function encodeIpv4FlagsAndOffset(input: Ipv4FlagsInput): Ipv4FlagsResult {
  const reserved = Boolean(input.reserved);
  const df = Boolean(input.df);
  const mf = Boolean(input.mf);
  const { byteOffset } = input;

  if (
    !Number.isInteger(byteOffset) ||
    byteOffset < 0 ||
    byteOffset > 65528 ||
    byteOffset % 8 !== 0
  ) {
    throw new RangeError(
      `IPv4 fragment byteOffset must be an integer multiple of 8 between 0 and 65528, received ${byteOffset}`,
    );
  }

  const fragOffsetUnits = byteOffset / 8;
  const word16 =
    ((reserved ? 1 : 0) << 15) |
    ((df ? 1 : 0) << 14) |
    ((mf ? 1 : 0) << 13) |
    (fragOffsetUnits & 0x1fff);

  const flagsBits3 = `${reserved ? '1' : '0'}${df ? '1' : '0'}${mf ? '1' : '0'}`;
  const word16Hex = `0x${word16.toString(16).padStart(4, '0')}`;
  const word16Binary = word16.toString(2).padStart(16, '0');

  const filterParts = [
    `ip.flags.df == ${df ? 1 : 0}`,
    `ip.flags.mf == ${mf ? 1 : 0}`,
    `ip.frag_offset == ${fragOffsetUnits}`,
  ];

  return {
    reserved,
    df,
    mf,
    flagsBits3,
    fragOffsetUnits,
    byteOffset,
    word16,
    word16Hex,
    word16Binary,
    tsharkFilterHint: filterParts.join(' && '),
  };
}

/**
 * Extracts an arbitrary bit slice (big-endian network byte order) from a packet byte array.
 */
export function extractFieldBits(
  bytes: readonly number[],
  bitOffset: number,
  bitWidth: number,
): ExtractedFieldBits {
  if (bitOffset < 0 || bitWidth <= 0 || bitOffset + bitWidth > bytes.length * 8) {
    throw new RangeError(
      `Bit slice [${bitOffset}..${bitOffset + bitWidth}) out of bounds for ${bytes.length} bytes`,
    );
  }

  let bits = '';
  for (let i = 0; i < bitWidth; i++) {
    const absBit = bitOffset + i;
    const byteIdx = Math.floor(absBit / 8);
    const bitInByte = 7 - (absBit % 8);
    const bitVal = (bytes[byteIdx] >> bitInByte) & 1;
    bits += String(bitVal);
  }

  const bigVal = BigInt(`0b${bits}`);
  const hexWidth = Math.ceil(bitWidth / 4);
  const hex = `0x${bigVal.toString(16).padStart(hexWidth, '0')}`;
  return {
    hex,
    binary: bits,
    decimal: bigVal.toString(10),
  };
}
