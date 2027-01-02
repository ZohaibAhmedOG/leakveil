module.exports = [
  {
    id: 'npm-access-token',
    name: 'npm Access Token',
    provider: 'npm',
    severity: 'critical',
    description: 'npm access token (npm_...) granting registry publish and package access.',
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
    minEntropy: 3.4,
  },
];
