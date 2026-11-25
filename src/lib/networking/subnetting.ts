export type RfcAddressClass =
  | 'RFC 1918 Private'
  | 'RFC 6598 CGNAT'
  | 'RFC 3927 Link-Local'
  | 'RFC 1122 Loopback'
  | 'RFC 5737 TEST-NET-1'
  | 'RFC 5737 TEST-NET-2'
  | 'RFC 5737 TEST-NET-3'
  | 'RFC 1122 "This" Network'
  | 'RFC 5771 Multicast'
  | 'RFC 1112 Reserved'
  | 'Full IPv4 Space (/0)'
  | 'Public / Global Unicast';

export interface BinaryOctetInfo {
  octetIndex: number;
  decimal: number;
  bits: string;
  networkBitsCount: number;
  hostBitsCount: number;
}

export interface CidrAnalysis {
  input: string;
  hostAddress: string;
  hostInt: number;
  prefixLength: number;
  networkAddress: string;
  networkInt: number;
  broadcastAddress: string;
  broadcastInt: number;
  netmask: string;
  netmaskInt: number;
  wildcardMask: string;
  wildcardInt: number;
  totalAddresses: number;
  usableHostCount: number;
  firstUsable: string;
  lastUsable: string;
  binaryOctets: readonly BinaryOctetInfo[];
  bitBoundaryIndex: number;
  rfcClass: RfcAddressClass;
  rangeNote: string;
  isPointToPoint: boolean;
  isHostRoute: boolean;
  isHostAddressNetwork: boolean;
  isHostAddressBroadcast: boolean;
}

export interface VlsmRequirement {
  name: string;
  hosts: number;
}

export interface VlsmOptions {
  allowRfc3021?: boolean;
}

export interface VlsmAllocation {
  name: string;
  requestedHosts: number;
  prefixLength: number;
  cidr: string;
  networkAddress: string;
  broadcastAddress: string;
  netmask: string;
  wildcardMask: string;
  firstUsable: string;
  lastUsable: string;
  usableHostCount: number;
  blockSize: number;
  wastedHosts: number;
}

export interface VlsmAllocationResult {
  fits: boolean;
  base: CidrAnalysis;
  allocations: VlsmAllocation[];
  unallocated: VlsmRequirement[];
  totalAllocatedAddresses: number;
  remainingAddresses: number;
  utilizationPercent: number;
  error?: string;
}

export type PracticeTier = 1 | 2 | 3;

export interface SubnetPracticeQuestion {
  id: string;
  tier: PracticeTier;
  prompt: string;
  hint: string;
  placeholder: string;
  expectedAnswer: string;
  acceptableAnswers: readonly string[];
  explanation: string;
}

export interface PracticeCheckResult {
  correct: boolean;
  normalizedInput: string;
  expectedAnswer: string;
  feedback: string;
}

const OCTET_PATTERN = /^(0|[1-9]\d{0,2})$/;
const PREFIX_PATTERN = /^(0|[1-9]\d?)$/;

/**
 * Parses a dotted-quad IPv4 string into an unsigned 32-bit integer.
 */
export function parseIpv4(input: string): number {
  const trimmed = input.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4 address "${input}": expected 4 octets separated by dots.`);
  }

  let result = 0;
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!OCTET_PATTERN.test(part)) {
      throw new Error(`Invalid IPv4 octet "${part}" in "${input}".`);
    }
    const val = Number(part);
    if (val < 0 || val > 255) {
      throw new Error(`IPv4 octet ${val} out of range (0–255) in "${input}".`);
    }
    result = ((result << 8) | val) >>> 0;
  }
  return result;
}

/**
 * Formats an unsigned 32-bit integer into a dotted-quad IPv4 string.
 */
export function formatIpv4(ipInt: number): string {
  if (!Number.isInteger(ipInt) || ipInt < 0 || ipInt > 0xffffffff) {
    throw new RangeError(`IPv4 integer out of 32-bit unsigned range: ${ipInt}`);
  }
  return [(ipInt >>> 24) & 0xff, (ipInt >>> 16) & 0xff, (ipInt >>> 8) & 0xff, ipInt & 0xff].join(
    '.',
  );
}

/**
 * Converts a CIDR prefix length (0–32) to an unsigned 32-bit subnet mask integer.
 */
export function prefixToMask(prefixLength: number): number {
  if (!Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > 32) {
    throw new RangeError(`Prefix length must be an integer 0..32, received ${prefixLength}`);
  }
  if (prefixLength === 0) {
    return 0;
  }
  return (0xffffffff << (32 - prefixLength)) >>> 0;
}

interface SpecialRangeDef {
  cidr: string;
  startInt: number;
  endInt: number;
  rfcClass: RfcAddressClass;
  note: string;
}

const SPECIAL_RANGES: readonly SpecialRangeDef[] = [
  {
    cidr: '192.0.2.0/24',
    startInt: 0xc0000200,
    endInt: 0xc00002ff,
    rfcClass: 'RFC 5737 TEST-NET-1',
    note: 'Reserved for documentation and example code (not globally routable).',
  },
  {
    cidr: '198.51.100.0/24',
    startInt: 0xc6336400,
    endInt: 0xc63364ff,
    rfcClass: 'RFC 5737 TEST-NET-2',
    note: 'Reserved for documentation and example code (not globally routable).',
  },
  {
    cidr: '203.0.113.0/24',
    startInt: 0xcb007100,
    endInt: 0xcb0071ff,
    rfcClass: 'RFC 5737 TEST-NET-3',
    note: 'Reserved for documentation and example code (not globally routable).',
  },
  {
    cidr: '10.0.0.0/8',
    startInt: 0x0a000000,
    endInt: 0x0affffff,
    rfcClass: 'RFC 1918 Private',
    note: 'Private Class A block (10.0.0.0/8) for internal networks; requires NAT to reach the internet.',
  },
  {
    cidr: '172.16.0.0/12',
    startInt: 0xac100000,
    endInt: 0xac1fffff,
    rfcClass: 'RFC 1918 Private',
    note: 'Private block (172.16.0.0/12, 172.16.0.0–172.31.255.255) for internal networks.',
  },
  {
    cidr: '192.168.0.0/16',
    startInt: 0xc0a80000,
    endInt: 0xc0a8ffff,
    rfcClass: 'RFC 1918 Private',
    note: 'Private Class C block (192.168.0.0/16) commonly used in enterprise and home LANs.',
  },
  {
    cidr: '100.64.0.0/10',
    startInt: 0x64400000,
    endInt: 0x647fffff,
    rfcClass: 'RFC 6598 CGNAT',
    note: 'Shared Address Space (100.64.0.0/10) for Carrier-Grade NAT so ISP subscribers do not collide with RFC 1918.',
  },
  {
    cidr: '169.254.0.0/16',
    startInt: 0xa9fe0000,
    endInt: 0xa9feffff,
    rfcClass: 'RFC 3927 Link-Local',
    note: 'Link-local / APIPA space (169.254.0.0/16) auto-configured when DHCP fails; never forwarded off-link.',
  },
  {
    cidr: '127.0.0.0/8',
    startInt: 0x7f000000,
    endInt: 0x7fffffff,
    rfcClass: 'RFC 1122 Loopback',
    note: 'Host loopback block (127.0.0.0/8); packets stay inside the local TCP/IP stack.',
  },
  {
    cidr: '0.0.0.0/8',
    startInt: 0x00000000,
    endInt: 0x00ffffff,
    rfcClass: 'RFC 1122 "This" Network',
    note: '"This" host on this network (0.0.0.0/8); valid only as a source before address assignment.',
  },
  {
    cidr: '224.0.0.0/4',
    startInt: 0xe0000000,
    endInt: 0xefffffff,
    rfcClass: 'RFC 5771 Multicast',
    note: 'IPv4 multicast group space (224.0.0.0–239.255.255.255), formerly Class D.',
  },
  {
    cidr: '240.0.0.0/4',
    startInt: 0xf0000000,
    endInt: 0xffffffff,
    rfcClass: 'RFC 1112 Reserved',
    note: 'Reserved for future use (240.0.0.0–255.255.255.255, includes 255.255.255.255 limited broadcast).',
  },
];

function classifySubnet(
  networkInt: number,
  broadcastInt: number,
  prefixLength: number,
): { rfcClass: RfcAddressClass; rangeNote: string } {
  if (prefixLength === 0) {
    return {
      rfcClass: 'Full IPv4 Space (/0)',
      rangeNote:
        '0.0.0.0/0 matches the entire 32-bit IPv4 space (4,294,967,296 addresses) and represents the default route.',
    };
  }

  for (const range of SPECIAL_RANGES) {
    if (networkInt >= range.startInt && broadcastInt <= range.endInt) {
      return { rfcClass: range.rfcClass, rangeNote: range.note };
    }
  }

  return {
    rfcClass: 'Public / Global Unicast',
    rangeNote: 'Globally routable IPv4 unicast block (unless filtered or locally allocated).',
  };
}

/**
 * Analyzes an IPv4 CIDR string (e.g. "192.168.1.50/24") including RFC 3021 /31, /32, and /0 edge cases.
 */
export function analyzeCidr(cidrInput: string): CidrAnalysis {
  const trimmed = cidrInput.trim();
  const slashParts = trimmed.split('/');
  if (slashParts.length !== 2) {
    throw new Error(`Invalid CIDR notation "${cidrInput}": expected "<ip>/<prefix>".`);
  }

  const [ipStr, prefixStr] = slashParts;
  if (!PREFIX_PATTERN.test(prefixStr)) {
    throw new Error(`Invalid prefix length "${prefixStr}" in "${cidrInput}".`);
  }

  const prefixLength = Number(prefixStr);
  if (prefixLength < 0 || prefixLength > 32) {
    throw new Error(`Prefix length ${prefixLength} out of range (0–32) in "${cidrInput}".`);
  }

  const hostInt = parseIpv4(ipStr);
  const netmaskInt = prefixToMask(prefixLength);
  const wildcardInt = ~netmaskInt >>> 0;
  const networkInt = (hostInt & netmaskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;

  const totalAddresses = 2 ** (32 - prefixLength);
  const isPointToPoint = prefixLength === 31;
  const isHostRoute = prefixLength === 32;

  let usableHostCount: number;
  let firstUsableInt: number;
  let lastUsableInt: number;

  if (isHostRoute) {
    usableHostCount = 1;
    firstUsableInt = networkInt;
    lastUsableInt = networkInt;
  } else if (isPointToPoint) {
    usableHostCount = 2;
    firstUsableInt = networkInt;
    lastUsableInt = broadcastInt;
  } else {
    usableHostCount = totalAddresses - 2;
    firstUsableInt = (networkInt + 1) >>> 0;
    lastUsableInt = (broadcastInt - 1) >>> 0;
  }

  const networkAddress = formatIpv4(networkInt);
  const broadcastAddress = formatIpv4(broadcastInt);

  const binaryOctets: BinaryOctetInfo[] = [];
  for (let i = 0; i < 4; i++) {
    const shift = (3 - i) * 8;
    const decimal = (networkInt >>> shift) & 0xff;
    const bits = decimal.toString(2).padStart(8, '0');
    const networkBitsCount = Math.max(0, Math.min(8, prefixLength - i * 8));
    const hostBitsCount = 8 - networkBitsCount;
    binaryOctets.push({
      octetIndex: i,
      decimal,
      bits,
      networkBitsCount,
      hostBitsCount,
    });
  }

  const baseClass = classifySubnet(networkInt, broadcastInt, prefixLength);
  let rangeNote = baseClass.rangeNote;
  if (isPointToPoint) {
    rangeNote = `RFC 3021 /31 point-to-point link: both addresses (${networkAddress} and ${broadcastAddress}) are usable with no network/broadcast overhead. ${baseClass.rangeNote}`;
  } else if (isHostRoute) {
    rangeNote = `/32 single-host route (${networkAddress}): identifies one exact IPv4 interface (loopbacks, static host routes). ${baseClass.rangeNote}`;
  }

  return {
    input: trimmed,
    hostAddress: formatIpv4(hostInt),
    hostInt,
    prefixLength,
    networkAddress,
    networkInt,
    broadcastAddress,
    broadcastInt,
    netmask: formatIpv4(netmaskInt),
    netmaskInt,
    wildcardMask: formatIpv4(wildcardInt),
    wildcardInt,
    totalAddresses,
    usableHostCount,
    firstUsable: formatIpv4(firstUsableInt),
    lastUsable: formatIpv4(lastUsableInt),
    binaryOctets,
    bitBoundaryIndex: prefixLength,
    rfcClass: baseClass.rfcClass,
    rangeNote,
    isPointToPoint,
    isHostRoute,
    isHostAddressNetwork: prefixLength <= 30 && hostInt === networkInt,
    isHostAddressBroadcast: prefixLength <= 30 && hostInt === broadcastInt,
  };
}

function minimumPrefixForHosts(hosts: number, allowRfc3021: boolean): number {
  if (!Number.isInteger(hosts) || hosts < 1) {
    throw new Error(`Host requirement must be a positive integer, received ${hosts}.`);
  }
  if (allowRfc3021) {
    if (hosts === 1) return 32;
    if (hosts === 2) return 31;
  }
  for (let hostBits = 2; hostBits <= 32; hostBits++) {
    const usable = 2 ** hostBits - 2;
    if (usable >= hosts) {
      return 32 - hostBits;
    }
  }
  throw new Error(`Host requirement ${hosts} exceeds IPv4 address space.`);
}

/**
 * Allocates Variable-Length Subnet Mask (VLSM) subnets inside a base CIDR block.
 * Sorts requirements largest-first so every allocated subnet aligns cleanly on its block boundary.
 */
export function allocateVlsm(
  baseCidr: string,
  hostRequirements: readonly VlsmRequirement[],
  options: VlsmOptions = {},
): VlsmAllocationResult {
  const base = analyzeCidr(baseCidr);
  const allowRfc3021 = Boolean(options.allowRfc3021);

  if (hostRequirements.length === 0) {
    return {
      fits: true,
      base,
      allocations: [],
      unallocated: [],
      totalAllocatedAddresses: 0,
      remainingAddresses: base.totalAddresses,
      utilizationPercent: 0,
    };
  }

  const normalized = hostRequirements.map((req, idx) => {
    const name = req.name.trim() || `Subnet ${idx + 1}`;
    const prefixLength = minimumPrefixForHosts(req.hosts, allowRfc3021);
    const blockSize = 2 ** (32 - prefixLength);
    return { name, hosts: req.hosts, prefixLength, blockSize, originalIndex: idx };
  });

  normalized.sort((a, b) => b.blockSize - a.blockSize || a.originalIndex - b.originalIndex);

  const allocations: VlsmAllocation[] = [];
  const unallocated: VlsmRequirement[] = [];
  let cursor = base.networkInt;
  let totalAllocatedAddresses = 0;

  for (const req of normalized) {
    const subnetEnd = cursor + req.blockSize - 1;
    if (req.prefixLength < base.prefixLength || subnetEnd > base.broadcastInt) {
      unallocated.push({ name: req.name, hosts: req.hosts });
      continue;
    }

    const cidr = `${formatIpv4(cursor)}/${req.prefixLength}`;
    const analysis = analyzeCidr(cidr);
    allocations.push({
      name: req.name,
      requestedHosts: req.hosts,
      prefixLength: req.prefixLength,
      cidr,
      networkAddress: analysis.networkAddress,
      broadcastAddress: analysis.broadcastAddress,
      netmask: analysis.netmask,
      wildcardMask: analysis.wildcardMask,
      firstUsable: analysis.firstUsable,
      lastUsable: analysis.lastUsable,
      usableHostCount: analysis.usableHostCount,
      blockSize: req.blockSize,
      wastedHosts: analysis.usableHostCount - req.hosts,
    });
    cursor += req.blockSize;
    totalAllocatedAddresses += req.blockSize;
  }

  const fits = unallocated.length === 0;
  const remainingAddresses = Math.max(0, base.totalAddresses - totalAllocatedAddresses);
  const utilizationPercent = Number(
    ((totalAllocatedAddresses / base.totalAddresses) * 100).toFixed(2),
  );

  return {
    fits,
    base,
    allocations,
    unallocated,
    totalAllocatedAddresses,
    remainingAddresses,
    utilizationPercent,
    error: fits
      ? undefined
      : `Insufficient space in ${base.networkAddress}/${base.prefixLength}: ${unallocated
          .map((u) => `${u.name} (${u.hosts} hosts)`)
          .join(', ')} could not fit.`,
  };
}

function lcgNext(seed: number): number {
  return (Math.imul(1664525, seed >>> 0) + 1013904223) >>> 0;
}

/**
 * Generates deterministic Tier 1–3 subnetting practice questions from a seed.
 */
export function generatePracticeQuestion(tier: PracticeTier, seed: number): SubnetPracticeQuestion {
  let state = seed >>> 0 || 1;
  const nextInt = (max: number): number => {
    state = lcgNext(state);
    return state % max;
  };

  if (tier === 1) {
    const prefixes = [24, 25, 26, 27, 28, 29, 30];
    const prefix = prefixes[nextInt(prefixes.length)];
    const thirdOctet = 10 + nextInt(40);
    const fourthOctet = 1 + nextInt(250);
    const cidr = `192.168.${thirdOctet}.${fourthOctet}/${prefix}`;
    const info = analyzeCidr(cidr);
    const kind = nextInt(3);

    if (kind === 0) {
      return {
        id: `t1-${seed}`,
        tier,
        prompt: `What is the network address for ${cidr}?`,
        hint: `Block size in the 4th octet is 2^(32-${prefix}) = ${info.totalAddresses}.`,
        placeholder: 'e.g. 192.168.10.64',
        expectedAnswer: info.networkAddress,
        acceptableAnswers: [info.networkAddress, `${info.networkAddress}/${prefix}`],
        explanation: `${cidr} has netmask ${info.netmask} (block size ${info.totalAddresses}). Network = ${info.networkAddress}.`,
      };
    }
    if (kind === 1) {
      return {
        id: `t1-${seed}`,
        tier,
        prompt: `What is the broadcast address for ${cidr}?`,
        hint: `Broadcast is the last address in the /${prefix} block (network + ${info.totalAddresses - 1}).`,
        placeholder: 'e.g. 192.168.10.127',
        expectedAnswer: info.broadcastAddress,
        acceptableAnswers: [info.broadcastAddress],
        explanation: `Network is ${info.networkAddress}; adding ${info.totalAddresses - 1} yields broadcast ${info.broadcastAddress}.`,
      };
    }
    return {
      id: `t1-${seed}`,
      tier,
      prompt: `How many usable host addresses exist in a /${prefix} IPv4 subnet?`,
      hint: `Formula: 2^(32 - ${prefix}) - 2.`,
      placeholder: 'e.g. 62',
      expectedAnswer: String(info.usableHostCount),
      acceptableAnswers: [String(info.usableHostCount)],
      explanation: `2^${32 - prefix} - 2 = ${info.totalAddresses} - 2 = ${info.usableHostCount} usable hosts.`,
    };
  }

  if (tier === 2) {
    const kind = nextInt(3);
    if (kind === 0) {
      const prefixes = [18, 19, 20, 21, 22, 23];
      const prefix = prefixes[nextInt(prefixes.length)];
      const secondOctet = 16 + nextInt(16);
      const thirdOctet = 5 + nextInt(200);
      const fourthOctet = 1 + nextInt(200);
      const cidr = `172.${secondOctet}.${thirdOctet}.${fourthOctet}/${prefix}`;
      const info = analyzeCidr(cidr);
      return {
        id: `t2-${seed}`,
        tier,
        prompt: `Cross-octet boundary: what is the network address of ${cidr}?`,
        hint: `Look at octet 3: 2^(24 - ${prefix}) = ${2 ** (24 - prefix)} increment.`,
        placeholder: 'e.g. 172.16.16.0',
        expectedAnswer: info.networkAddress,
        acceptableAnswers: [info.networkAddress, `${info.networkAddress}/${prefix}`],
        explanation: `Netmask is ${info.netmask}; zeroing host bits yields ${info.networkAddress}.`,
      };
    }
    if (kind === 1) {
      const prefixes = [21, 22, 23, 25, 26, 27];
      const prefix = prefixes[nextInt(prefixes.length)];
      const info = analyzeCidr(`10.0.0.0/${prefix}`);
      return {
        id: `t2-${seed}`,
        tier,
        prompt: `What is the Cisco/ACL wildcard mask for a /${prefix} subnet?`,
        hint: `Wildcard mask = 255.255.255.255 minus the subnet mask (${info.netmask}).`,
        placeholder: 'e.g. 0.0.3.255',
        expectedAnswer: info.wildcardMask,
        acceptableAnswers: [info.wildcardMask],
        explanation: `/${prefix} has netmask ${info.netmask}, so bitwise NOT gives wildcard ${info.wildcardMask}.`,
      };
    }
    const pairBase = (nextInt(50) + 1) * 2;
    const cidr = `10.10.0.${pairBase}/31`;
    const info = analyzeCidr(cidr);
    return {
      id: `t2-${seed}`,
      tier,
      prompt: `Per RFC 3021, how many usable host addresses does ${cidr} provide on a router point-to-point link?`,
      hint: `RFC 3021 removes network/broadcast overhead for /31 links.`,
      placeholder: 'e.g. 2',
      expectedAnswer: String(info.usableHostCount),
      acceptableAnswers: [String(info.usableHostCount)],
      explanation: `A /31 link provides 2 usable point-to-point addresses (${info.firstUsable} and ${info.lastUsable}).`,
    };
  }

  // Tier 3: VLSM allocation challenge
  const thirdOctet = 10 + nextInt(90);
  const baseCidr = `192.168.${thirdOctet}.0/24`;
  const bigHostsOptions = [50, 60, 100, 110];
  const smallHostsOptions = [12, 20, 25, 28];
  const bigHosts = bigHostsOptions[nextInt(bigHostsOptions.length)];
  const smallHosts = smallHostsOptions[nextInt(smallHostsOptions.length)];
  const vlsm = allocateVlsm(baseCidr, [
    { name: 'Corp-LAN', hosts: bigHosts },
    { name: 'DMZ', hosts: smallHosts },
  ]);
  const secondAlloc = vlsm.allocations[1];

  return {
    id: `t3-${seed}`,
    tier,
    prompt: `Using VLSM on ${baseCidr}, allocate Corp-LAN (${bigHosts} hosts) first, then DMZ (${smallHosts} hosts). What is the CIDR of the DMZ subnet?`,
    hint: `Allocate the largest block (${bigHosts} hosts -> /${vlsm.allocations[0].prefixLength}) at .0, then start DMZ immediately after it.`,
    placeholder: 'e.g. 192.168.10.128/27',
    expectedAnswer: secondAlloc.cidr,
    acceptableAnswers: [secondAlloc.cidr],
    explanation: `Corp-LAN needs /${vlsm.allocations[0].prefixLength} (${vlsm.allocations[0].cidr}, ${vlsm.allocations[0].blockSize} IPs). DMZ starts at ${secondAlloc.networkAddress} with /${secondAlloc.prefixLength} (${secondAlloc.usableHostCount} usable) -> ${secondAlloc.cidr}.`,
  };
}

/**
 * Validates a user's practice answer against a SubnetPracticeQuestion.
 */
export function checkPracticeAnswer(
  question: SubnetPracticeQuestion,
  userAnswer: string,
): PracticeCheckResult {
  const normalizedInput = userAnswer.trim().replace(/\s+/g, '');
  const correct = question.acceptableAnswers.some(
    (ans) => ans.toLowerCase() === normalizedInput.toLowerCase(),
  );

  return {
    correct,
    normalizedInput,
    expectedAnswer: question.expectedAnswer,
    feedback: correct
      ? `Correct! ${question.explanation}`
      : `Not quite (expected ${question.expectedAnswer}). ${question.explanation}`,
  };
}
