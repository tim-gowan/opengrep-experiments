/**
 * MIT License
 * Copyright (c) ShopOps internal tools
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files.
 *
 * First-party ShopOps helper. The banner is shared snippet boilerplate
 * (pattern #17), not evidence this folder is a copied library.
 */

function formatMoney(cents) {
  var dollars = (Number(cents) || 0) / 100;
  return "$" + dollars.toFixed(2);
}

module.exports = { formatMoney: formatMoney };
