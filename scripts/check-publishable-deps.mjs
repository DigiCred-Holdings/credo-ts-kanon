import { readFileSync } from 'node:fs'

const { dependencies, optionalDependencies, peerDependencies } = JSON.parse(readFileSync('package.json', 'utf8'))
const local = Object.entries({ ...dependencies, ...optionalDependencies, ...peerDependencies }).filter(([, spec]) => /^(file|link):/.test(spec))
if (local.length > 0) {
  console.error(`package.json cannot be published with local dependencies: ${local.map(([name, spec]) => `${name}@${spec}`).join(', ')}`)
  process.exit(1)
}
