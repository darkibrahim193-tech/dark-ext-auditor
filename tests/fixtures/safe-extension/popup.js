// Safe fixture: local storage only, no network.
chrome.storage.local.get('notes', function (data) {
  document.title = data.notes || 'Notes';
});
