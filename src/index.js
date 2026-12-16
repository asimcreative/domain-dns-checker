// Programmatic API.
export { checkDomain, ALL_CHECKS } from './check.js';
export { query, queryTypes, normalize, RECORD_TYPES } from './lookup.js';
export { normalizeDomain, parseResolverSpec, createResolver, PUBLIC_RESOLVERS } from './resolvers.js';
export { checkSpf, parseSpf, countLookups } from './checks/spf.js';
export { checkDmarc, parseDmarc, organizationalDomain } from './checks/dmarc.js';
export { checkDkim, parseDkim, rsaKeyBits, COMMON_SELECTORS } from './checks/dkim.js';
export { checkMx, checkNs, checkSoa, checkCaa } from './checks/zone.js';
export { checkWww } from './checks/web.js';
export { checkPropagation } from './propagation.js';
export { formatTable, formatJson, formatMarkdown } from './format.js';
export { main } from './cli.js';
