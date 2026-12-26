(function () {
  'use strict';
  var choice = 'auto';
  try {
    choice = localStorage.getItem('scriptmitm.theme') || 'auto';
  } catch (_) {}
  if (choice !== 'light' && choice !== 'dark') choice = 'auto';
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var resolved = choice === 'auto' ? (media && media.matches ? 'dark' : 'light') : choice;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.style.colorScheme = resolved;
})();
