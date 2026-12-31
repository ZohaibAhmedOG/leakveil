'use strict';

module.exports = [
  {
    id: 'gitlab-pat',
    provider: 'gitlab',
    title: 'GitLab Personal or Trigger Access Token',
    severity: 'critical',
    pattern: /\bglp(?:at|tt)-[A-Za-z0-9_-]{20,40}\b/,
    minEntropy: 3.3
  }
];
