/**
 * MIT License
 * Copyright (c) ShopOps internal tools
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files.
 *
 * First-party support widget. Renders an order note the agent typed.
 */

function renderOrderNote(noteHtml) {
  var el = document.getElementById("order-note");
  if (!el) {
    return;
  }
  // #FVULN-a117lib1
  el.innerHTML = noteHtml;
}

module.exports = { renderOrderNote: renderOrderNote };
