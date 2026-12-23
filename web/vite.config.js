import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const webRoot = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(webRoot, '..');

const STATIC_FILES = [
  'home.html',
  'veg-flyer.html',
  'wholesale-flyer.html',
  'sw.js',
  'portal-boot.js',
  'refresh.html',
  'manifest.json',
  'CNAME',
];

const LEGACY_DIRS = [
  { from: 'rota', to: path.join('_legacy', 'rota') },
  { from: 'management', to: path.join('_legacy', 'management') },
  { from: 'timesheet', to: path.join('_legacy', 'timesheet') },
];

function copyRecursive(src, dest) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) copyRecursive(path.join(src, entry), path.join(dest, entry));
    return;
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
}

function contentType(file) {
  const ext = path.extname(file).toLowerCase();
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.txt': 'text/plain; charset=utf-8',
  };
  return types[ext] || 'application/octet-stream';
}

function resolveStatic(urlPath) {
  const rel = decodeURIComponent(urlPath.split('?')[0]).replace(/^\/+/, '');
  if (!rel || rel.includes('..')) return null;
  const maps = [
    ['assets/', 'assets'],
    ['assets', 'assets'],
    ['picking-sheets/', 'picking-sheets'],
    ['picking-sheets', 'picking-sheets'],
    ['staff-portal/', 'staff-portal'],
    ['staff-portal', 'staff-portal'],
    ['_legacy/rota/', 'rota'],
    ['_legacy/rota', 'rota'],
    ['_legacy/management/', 'management'],
    ['_legacy/management', 'management'],
    ['_legacy/timesheet/', 'timesheet'],
    ['_legacy/timesheet', 'timesheet'],
  ];
  for (const [prefix, folder] of maps) {
    const clean = prefix.replace(/\/$/, '');
    if (rel === clean || rel.startsWith(clean + '/')) {
      const rest = rel.slice(clean.length).replace(/^\//, '');
      return path.join(repoRoot, folder, rest);
    }
  }
  if (STATIC_FILES.includes(rel)) return path.join(repoRoot, rel);
  return null;
}

function hallanStatic() {
  return {
    name: 'hallan-static',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const file = resolveStatic(req.url || '/');
        if (!file || !fs.existsSync(file)) return next();
        const stat = fs.statSync(file);
        const target = stat.isDirectory() ? path.join(file, 'index.html') : file;
        if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) return next();
        res.setHeader('Content-Type', contentType(target));
        fs.createReadStream(target).pipe(res);
      });
    },
    closeBundle() {
      const dist = path.join(webRoot, 'dist');
      for (const item of STATIC_FILES) {
        const src = path.join(repoRoot, item);
        if (fs.existsSync(src)) copyRecursive(src, path.join(dist, item));
      }
      for (const dir of ['assets', 'picking-sheets', 'staff-portal']) {
        const src = path.join(repoRoot, dir);
        if (fs.existsSync(src)) copyRecursive(src, path.join(dist, dir));
      }
      for (const dir of LEGACY_DIRS) {
        const src = path.join(repoRoot, dir.from);
        if (fs.existsSync(src)) copyRecursive(src, path.join(dist, dir.to));
      }
      const index = path.join(dist, 'index.html');
      if (fs.existsSync(index)) fs.copyFileSync(index, path.join(dist, '404.html'));
    },
  };
}

export default defineConfig({
  plugins: [react(), hallanStatic()],
});
