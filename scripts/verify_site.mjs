import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');
const DIST = join(ROOT, 'dist');
const MANIFEST_PATH = join(ROOT, 'public', 'pcaps', 'manifest.json');
const rawBase = process.env.SITE_BASE || '/';
const basePrefix = rawBase === '/' ? '' : `/${rawBase.replace(/^\/+|\/+$/g, '')}`;

function walkFiles(dir, results = []) {
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === '.venv' || entry === '.git') continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkFiles(full, results);
    } else {
      results.push(full);
    }
  }
  return results;
}

const errors = [];
const allowForwardLinks = process.argv.includes('--allow-forward-links');

// 1. Assert zero .pptx files anywhere in repository
const pptxFiles = walkFiles(ROOT).filter((f) => f.toLowerCase().endsWith('.pptx'));
if (pptxFiles.length > 0) {
  errors.push(`Forbidden .pptx files found: ${pptxFiles.join(', ')}`);
}

// 2. Assert dist/ exists
if (!existsSync(DIST)) {
  errors.push(`Missing build output directory: ${DIST}`);
} else {
  const htmlFiles = walkFiles(DIST).filter((f) => f.endsWith('.html'));
  const attrRe = /(?:href|src|data-preview-url|data-pcap-url)=["']([^"']+)["']/g;
  const brokenTableRe = /<p[^>]*>[^<]*\|[^<]*---[^<]*\|/;
  const svgBlockRe = /<svg\b[\s\S]*?<\/svg>/g;
  const pInsideSvgRe = /<p[\s>]/i;

  for (const htmlPath of htmlFiles) {
    const html = readFileSync(htmlPath, 'utf-8');
    if (brokenTableRe.test(html)) {
      errors.push(`Unparsed Markdown table rendered as <p> in ${htmlPath.replace(DIST, 'dist')}`);
    }
    for (const svgMatch of html.matchAll(svgBlockRe)) {
      if (pInsideSvgRe.test(svgMatch[0])) {
        errors.push(`Broken <svg> containing <p> tag in ${htmlPath.replace(DIST, 'dist')}`);
      }
    }
    for (const match of html.matchAll(attrRe)) {
      const rawRef = match[1];
      if (
        !rawRef ||
        rawRef.startsWith('http://') ||
        rawRef.startsWith('https://') ||
        rawRef.startsWith('mailto:') ||
        rawRef.startsWith('data:') ||
        rawRef.startsWith('#') ||
        rawRef.startsWith('javascript:')
      ) {
        continue;
      }
      const cleanRef = rawRef.split('#')[0].split('?')[0];
      if (!cleanRef) continue;
      if (
        allowForwardLinks &&
        (cleanRef.startsWith('/modules/') ||
          cleanRef.startsWith('/labs/') ||
          cleanRef.startsWith('/instructor/m'))
      ) {
        continue;
      }

      let targetPath;
      if (cleanRef.startsWith('/')) {
        if (basePrefix) {
          if (cleanRef !== basePrefix && !cleanRef.startsWith(`${basePrefix}/`)) {
            errors.push(
              `Unprefixed root-relative reference '${rawRef}' (expected '${basePrefix}/...') in ${htmlPath.replace(DIST, 'dist')}`,
            );
            continue;
          }
          const stripped = cleanRef.slice(basePrefix.length) || '/';
          targetPath = join(DIST, stripped);
        } else {
          targetPath = join(DIST, cleanRef);
        }
      } else {
        targetPath = resolve(dirname(htmlPath), cleanRef);
      }

      const candidates = [targetPath, join(targetPath, 'index.html'), `${targetPath}.html`];
      if (!candidates.some((c) => existsSync(c))) {
        errors.push(`Broken internal reference '${rawRef}' in ${htmlPath.replace(DIST, 'dist')}`);
      }
    }
  }
}

// 3. Assert manifest PCAPs exist in dist/pcaps/ and are linked on /labs/
if (existsSync(MANIFEST_PATH)) {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf-8'));
  const labsHtmlPath = join(DIST, 'labs', 'index.html');
  const labsHtml = existsSync(labsHtmlPath) ? readFileSync(labsHtmlPath, 'utf-8') : '';
  for (const cap of manifest.captures ?? []) {
    const builtPcap = join(DIST, 'pcaps', cap.path);
    if (!existsSync(builtPcap)) {
      errors.push(`Missing built PCAP asset from manifest: dist/pcaps/${cap.path}`);
    } else if (statSync(builtPcap).size !== cap.bytes) {
      errors.push(`Size mismatch on built PCAP dist/pcaps/${cap.path}`);
    }
    const expectedHref = `${basePrefix}/pcaps/${cap.path}`;
    if (labsHtml && !labsHtml.includes(expectedHref)) {
      errors.push(`PCAP '${expectedHref}' is not linked in dist/labs/index.html`);
    }
  }
} else {
  errors.push(`Missing PCAP manifest: ${MANIFEST_PATH}`);
}

// 4. Full-course completeness checks (enabled by default; skip only when --allow-forward-links is passed)
if (!allowForwardLinks) {
  const requiredRoutes = [
    'getting-started/setup/index.html',
    'getting-started/wireshark-primer/index.html',
    'labs/index.html',
    'reference/glossary/index.html',
    'reference/cheatsheet/index.html',
    'instructor/index.html',
    'instructor/m01-guide/index.html',
    'instructor/m02-guide/index.html',
    'instructor/m03-guide/index.html',
    'instructor/m04-guide/index.html',
    'instructor/m05-guide/index.html',
    'instructor/m06-guide/index.html',
    'instructor/m07-guide/index.html',
    'modules/01-packets-and-framing/index.html',
    'modules/01-packets-and-framing/lab/index.html',
    'modules/02-ip-tcp-and-udp/index.html',
    'modules/02-ip-tcp-and-udp/lab/index.html',
    'modules/03-common-network-protocols/index.html',
    'modules/03-common-network-protocols/lab/index.html',
    'modules/04-baseline-normal-traffic/index.html',
    'modules/04-baseline-normal-traffic/lab/index.html',
    'modules/05-configuring-routers-and-switches/index.html',
    'modules/05-configuring-routers-and-switches/lab/index.html',
    'modules/06-abnormal-and-malicious-traffic/index.html',
    'modules/06-abnormal-and-malicious-traffic/lab/index.html',
    'modules/07-detecting-and-remediating-bad-traffic/index.html',
    'modules/07-detecting-and-remediating-bad-traffic/lab/index.html',
  ];
  for (const route of requiredRoutes) {
    if (!existsSync(join(DIST, route))) {
      errors.push(`Missing required built route: dist/${route}`);
    }
  }

  const widgetChecks = [
    {
      route: 'modules/01-packets-and-framing/encapsulation-and-headers/index.html',
      selector: 'data-widget="packet-explorer"',
    },
    {
      route: 'modules/02-ip-tcp-and-udp/ipv4-ipv6-and-subnetting/index.html',
      selector: 'data-widget="subnet-calculator"',
    },
    {
      route: 'modules/02-ip-tcp-and-udp/tcp-handshake-and-state/index.html',
      selector: 'data-widget="tcp-walkthrough"',
    },
    {
      route: 'modules/07-detecting-and-remediating-bad-traffic/bpf-and-display-filters/index.html',
      selector: 'data-widget="filter-sandbox"',
    },
    {
      route: 'modules/01-packets-and-framing/lab/index.html',
      selector: 'data-widget="wireshark-viewer"',
    },
    {
      route: 'modules/03-common-network-protocols/arp-dhcp-dns-icmp/index.html',
      selector: 'data-widget="web-request-stepper"',
    },
    {
      route: 'modules/05-configuring-routers-and-switches/routing-intervlan-and-acls/index.html',
      selector: 'data-widget="switch-router-sim"',
    },
  ];
  for (const w of widgetChecks) {
    const p = join(DIST, w.route);
    if (!existsSync(p) || !readFileSync(p, 'utf-8').includes(w.selector)) {
      errors.push(`Widget '${w.selector}' missing from dist/${w.route}`);
    }
  }
}

if (errors.length > 0) {
  for (const err of errors) console.error('VERIFY ERROR:', err);
  process.exit(1);
}

console.log('Site verification passed cleanly (0 .pptx, valid links, valid PCAP assets).');
