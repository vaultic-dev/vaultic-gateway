/**
 * Vendored copy of vaultic-dev/vaultic's packages/rotation-executors — deliberately
 * dependency-free of Fastify/Prisma/any server-only concern so the same rotation provider logic
 * (ALTER ROLE/ACL/cloud-API calls) can run either in-process on the private Vaultic server or,
 * here, relayed to and executed by this Gateway for targets in a private network the server
 * can't reach directly. Kept as source (not an npm dependency) so this package builds and
 * publishes standalone; see packages/rotation-executors in the main monorepo for the
 * canonical/original copy and its own tests.
 */
export * from './rotation/index.js';
export * from './dynamic/index.js';
