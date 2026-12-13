import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { pathForView, componentName } from '../src/picking/paths.js';
import { STAFF_PATHS, staffComponentName } from '../src/staff/paths.js';
import { MANAGEMENT_PATHS, managementComponentName } from '../src/management/paths.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function viewIds(file) {
  const html = fs.readFileSync(path.join(root, file), 'utf8');
  return [...new Set([...html.matchAll(/id="(view-[a-z0-9-]+)"/g)].map((match) => match[1]))];
}

function writeArea({ folder, ids, pathFor, nameFor, prefix }) {
  const dir = path.join(web, 'src', folder, 'screens');
  fs.mkdirSync(dir, { recursive: true });
  const routes = [];
  const seen = new Map();
  for (const id of ids) {
    const route = pathFor(id);
    if (seen.has(route)) throw new Error(prefix + ' duplicate path ' + route + ' for ' + id + ' and ' + seen.get(route));
    seen.set(route, id);
    const component = nameFor(id);
    const fileName = id.replace(/^view-/, '') + '.jsx';
    const contents = `import { useLegacyScreen } from '../../legacy/useLegacyScreen';

export default function ${component}() {
  useLegacyScreen('${id}');
  return null;
}
`;
    fs.writeFileSync(path.join(dir, fileName), contents);
    routes.push({ path: route, viewId: id, fileName, component });
  }
  const imports = routes.map((route) => `import ${route.component} from './screens/${route.fileName}';`).join('\n');
  const list = routes.map((route) => `  { path: '${route.path}', viewId: '${route.viewId}', Page: ${route.component} },`).join('\n');
  const registry = `${imports}

export const ${prefix}Routes = [
${list}
];
`;
  fs.writeFileSync(path.join(web, 'src', folder, 'registry.jsx'), registry);
  return routes.length;
}

const pickingCount = writeArea({
  folder: 'picking',
  ids: viewIds('picking-sheets/index.html'),
  pathFor: pathForView,
  nameFor: componentName,
  prefix: 'picking',
});
const staffCount = writeArea({
  folder: 'staff',
  ids: Object.keys(STAFF_PATHS),
  pathFor: (id) => STAFF_PATHS[id],
  nameFor: staffComponentName,
  prefix: 'staff',
});
const managementCount = writeArea({
  folder: 'management',
  ids: Object.keys(MANAGEMENT_PATHS),
  pathFor: (id) => MANAGEMENT_PATHS[id],
  nameFor: managementComponentName,
  prefix: 'management',
});

console.log('picking', pickingCount, 'staff', staffCount, 'management', managementCount);
