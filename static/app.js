document.querySelectorAll('.flash').forEach(function (f) {
  setTimeout(function () { f.style.opacity = 0; setTimeout(function () { f.remove(); }, 400); }, 6000);
});
document.querySelectorAll('[data-confirm]').forEach(function (el) {
  el.addEventListener('submit', function (e) { if (!confirm(el.dataset.confirm)) e.preventDefault(); });
});
var drop = document.querySelector('.drop');
if (drop) {
  var inp = drop.querySelector('input'), txt = drop.querySelector('span');
  inp.addEventListener('change', function () { if (inp.files[0]) txt.textContent = inp.files[0].name + ' (' + Math.ceil(inp.files[0].size / 1024) + ' KB)'; });
  ['dragover', 'dragenter'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
  ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function () { drop.classList.remove('over'); }); });
  drop.addEventListener('drop', function (e) { e.preventDefault(); inp.files = e.dataTransfer.files; inp.dispatchEvent(new Event('change')); });
}
