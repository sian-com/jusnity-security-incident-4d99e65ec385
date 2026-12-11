/* lab-checkout-script v1 : 学習用デモストアのお支払いフォーム（架空データ専用） */
(function () {
  "use strict";
  var form = document.getElementById("lab-card-form");
  var out = document.getElementById("lab-checkout-result");
  if (!form || !out) {
    return;
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var data = new FormData(form);
    var body = {
      card_holder: String(data.get("card_holder") || ""),
      card_number: String(data.get("card_number") || ""),
      card_exp: String(data.get("card_exp") || ""),
      card_cvc: String(data.get("card_cvc") || ""),
      amount: 1200
    };
    fetch("/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        out.textContent = j.order_id ? "注文番号 " + j.order_id + "（末尾 " + j.card_last4 + "）" : "送信できませんでした";
      })
      .catch(function () { out.textContent = "送信できませんでした"; });
  });
})();
