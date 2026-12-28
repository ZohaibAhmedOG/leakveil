'use strict';

module.exports = [
  {
    id: 'shopify-access-token',
    provider: 'shopify',
    title: 'Shopify App or Admin Access Token',
    severity: 'critical',
    pattern: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/,
    minEntropy: 3.2
  }
];
