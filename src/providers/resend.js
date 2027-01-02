'use strict';

module.exports = [
  {
    id: 'resend-api-key',
    provider: 'resend',
    title: 'Resend API Key',
    severity: 'high',
    pattern: /\bre_[A-Za-z0-9_]{24,48}\b/,
    minEntropy: 3.4
  }
];
