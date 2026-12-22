// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

const siteUrl = process.env.SITE_URL || 'https://fitzgeralddaniel.github.io';
const rawBase = process.env.SITE_BASE || '/';
const normalizedBase = rawBase === '/' ? '/' : `/${rawBase.replace(/^\/+|\/+$/g, '')}`;
const basePrefix = normalizedBase === '/' ? '' : normalizedBase;

/**
 * @typedef {{ name?: string; value?: unknown }} MdxAttribute
 * @typedef {{
 *   type?: string;
 *   tagName?: string;
 *   name?: string;
 *   properties?: Record<string, unknown>;
 *   attributes?: MdxAttribute[];
 *   children?: HastNode[];
 * }} HastNode
 */

/**
 * Creates a rehype plugin that prepends the configured base subpath to root-relative
 * Markdown/MDX links and image sources when building for subpath hosting (e.g. GitHub Pages).
 * @param {string} prefix Normalized base prefix without trailing slash (e.g. '/Networking101').
 */
function rehypePrefixBase(prefix) {
  /** @param {string} val */
  const rewrite = (val) => {
    if (!val.startsWith('/') || val.startsWith('//')) return val;
    if (val === prefix || val.startsWith(`${prefix}/`)) return val;
    return `${prefix}${val}`;
  };

  /** @param {HastNode} node */
  const visit = (node) => {
    if (node.type === 'element' && node.properties) {
      if (node.tagName === 'a' && typeof node.properties.href === 'string') {
        node.properties.href = rewrite(node.properties.href);
      } else if (node.tagName === 'img' && typeof node.properties.src === 'string') {
        node.properties.src = rewrite(node.properties.src);
      }
    } else if (
      (node.type === 'mdxJsxFlowElement' || node.type === 'mdxJsxTextElement') &&
      Array.isArray(node.attributes)
    ) {
      const attrName = node.name === 'a' ? 'href' : node.name === 'img' ? 'src' : null;
      if (attrName) {
        for (const attr of node.attributes) {
          if (attr.name === attrName && typeof attr.value === 'string') {
            attr.value = rewrite(attr.value);
          }
        }
      }
    }
    if (Array.isArray(node.children)) {
      for (const child of node.children) visit(child);
    }
  };

  return function prefixBasePlugin() {
    /** @param {HastNode} tree */
    return (tree) => {
      visit(tree);
    };
  };
}

export default defineConfig({
  site: siteUrl,
  base: normalizedBase,
  markdown: {
    gfm: true,
    rehypePlugins: basePrefix ? [rehypePrefixBase(basePrefix)] : [],
  },
  integrations: [
    starlight({
      title: 'Networking101 — Fundamentals Course',
      description:
        'A beginner-friendly, hands-on Networking 101 course with plain-English explanations, interactive browser simulations, and guided Wireshark packet labs.',
      customCss: ['./src/styles/custom.css'],
      sidebar: [
        {
          label: 'Getting Started',
          items: [
            { label: 'Setup & Clone Walkthrough', link: '/getting-started/setup/' },
            { label: 'Wireshark & Capture Primer', link: '/getting-started/wireshark-primer/' },
          ],
        },
        {
          label: '1. What Is a Packet & Framing',
          items: [
            { label: 'Overview', link: '/modules/01-packets-and-framing/' },
            {
              label: 'Encapsulation & Headers',
              link: '/modules/01-packets-and-framing/encapsulation-and-headers/',
            },
            {
              label: 'Ethernet, MAC & MTU',
              link: '/modules/01-packets-and-framing/ethernet-mac-and-mtu/',
            },
            { label: 'Lab 1 (Tier 1–3)', link: '/modules/01-packets-and-framing/lab/' },
          ],
        },
        {
          label: '2. IP, TCP, and UDP',
          items: [
            { label: 'Overview', link: '/modules/02-ip-tcp-and-udp/' },
            {
              label: 'IPv4, IPv6 & Subnetting',
              link: '/modules/02-ip-tcp-and-udp/ipv4-ipv6-and-subnetting/',
            },
            {
              label: 'TCP Handshake & State',
              link: '/modules/02-ip-tcp-and-udp/tcp-handshake-and-state/',
            },
            {
              label: 'UDP & Transport Comparison',
              link: '/modules/02-ip-tcp-and-udp/udp-and-transport-comparison/',
            },
            { label: 'Lab 2 (Tier 1–3)', link: '/modules/02-ip-tcp-and-udp/lab/' },
          ],
        },
        {
          label: '3. Common Network Protocols',
          items: [
            { label: 'Overview', link: '/modules/03-common-network-protocols/' },
            {
              label: 'ARP, DHCP, DNS & ICMP',
              link: '/modules/03-common-network-protocols/arp-dhcp-dns-icmp/',
            },
            {
              label: 'HTTP, TLS, SSH & NTP',
              link: '/modules/03-common-network-protocols/http-tls-ssh-ntp/',
            },
            { label: 'Lab 3 (Tier 1–3)', link: '/modules/03-common-network-protocols/lab/' },
          ],
        },
        {
          label: '4. Baseline Normal Traffic',
          items: [
            { label: 'Overview', link: '/modules/04-baseline-normal-traffic/' },
            {
              label: 'Reading Normal Baselines',
              link: '/modules/04-baseline-normal-traffic/reading-normal-baselines/',
            },
            { label: 'Lab 4 (Tier 1–3)', link: '/modules/04-baseline-normal-traffic/lab/' },
          ],
        },
        {
          label: '5. Configuring Routers & Switches',
          items: [
            { label: 'Overview', link: '/modules/05-configuring-routers-and-switches/' },
            {
              label: 'VLANs, Trunks & STP',
              link: '/modules/05-configuring-routers-and-switches/vlans-trunks-and-stp/',
            },
            {
              label: 'Routing, Inter-VLAN & ACLs',
              link: '/modules/05-configuring-routers-and-switches/routing-intervlan-and-acls/',
            },
            {
              label: 'Lab 5 (Tier 1–3)',
              link: '/modules/05-configuring-routers-and-switches/lab/',
            },
          ],
        },
        {
          label: '6. Abnormal & Malicious Traffic',
          items: [
            { label: 'Overview', link: '/modules/06-abnormal-and-malicious-traffic/' },
            {
              label: 'Recon & Layer 2 Attacks',
              link: '/modules/06-abnormal-and-malicious-traffic/recon-and-l2-attacks/',
            },
            {
              label: 'Floods, DNS Tunneling & Beacons',
              link: '/modules/06-abnormal-and-malicious-traffic/floods-dns-tunneling-beaconing/',
            },
            {
              label: 'Lab 6 (Tier 1–3)',
              link: '/modules/06-abnormal-and-malicious-traffic/lab/',
            },
          ],
        },
        {
          label: '7. Detecting & Remediating Bad Traffic',
          items: [
            { label: 'Overview', link: '/modules/07-detecting-and-remediating-bad-traffic/' },
            {
              label: 'BPF vs. Display Filters',
              link: '/modules/07-detecting-and-remediating-bad-traffic/bpf-and-display-filters/',
            },
            {
              label: 'Triage, Containment & Remediation',
              link: '/modules/07-detecting-and-remediating-bad-traffic/triage-containment-remediation/',
            },
            {
              label: 'Lab 7 Capstone (Tier 1–3)',
              link: '/modules/07-detecting-and-remediating-bad-traffic/lab/',
            },
          ],
        },
        {
          label: 'Lab Captures & Reference',
          items: [
            { label: 'PCAP Lab Catalog (13 Captures)', link: '/labs/' },
            { label: 'Networking Glossary', link: '/reference/glossary/' },
            { label: 'Quick Reference Cheatsheet', link: '/reference/cheatsheet/' },
          ],
        },
        {
          label: 'Instructor Resources',
          items: [
            { label: 'Instructor Handbook', link: '/instructor/' },
            { label: 'Module 1 Guide', link: '/instructor/m01-guide/' },
            { label: 'Module 2 Guide', link: '/instructor/m02-guide/' },
            { label: 'Module 3 Guide', link: '/instructor/m03-guide/' },
            { label: 'Module 4 Guide', link: '/instructor/m04-guide/' },
            { label: 'Module 5 Guide', link: '/instructor/m05-guide/' },
            { label: 'Module 6 Guide', link: '/instructor/m06-guide/' },
            { label: 'Module 7 Guide', link: '/instructor/m07-guide/' },
          ],
        },
      ],
    }),
  ],
});
