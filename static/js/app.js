// Konfirmasi sebelum aksi berbahaya (hapus). File eksternal agar CSP tanpa 'unsafe-inline'.
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
});
