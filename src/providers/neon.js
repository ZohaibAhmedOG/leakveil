'use strict';

module.exports = [
  {
    id: 'neon-api-key',
    provider: 'neon',
    title: 'Neon Postgres API Key',
    severity: 'critical',
    pattern: /\bnapi_[A-Za-z0-9]{48,64}\b/,
    minEntropy: 3.4
  }
];
