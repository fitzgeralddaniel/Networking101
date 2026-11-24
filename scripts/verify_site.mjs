import { readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');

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

const allFiles = walkFiles(ROOT);
const pptxFiles = allFiles.filter((f) => f.toLowerCase().endsWith('.pptx'));
if (pptxFiles.length > 0) {
  console.error('Forbidden .pptx files found:', pptxFiles);
  process.exit(1);
}

console.log('Site verification skeleton OK (0 .pptx files).');
