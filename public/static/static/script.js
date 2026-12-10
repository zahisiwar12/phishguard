const formulaire = document.getElementById("formulaire");
const champ = document.getElementById("url");
const bouton = document.getElementById("bouton");
const zone = document.getElementById("analyse");

document.querySelectorAll(".chip-btn").forEach(b =>
  b.addEventListener("click", () => { champ.value = b.dataset.url; formulaire.requestSubmit(); }));

const LIBELLES = {
  URLLength: "Longueur de l'URL", DomainLength: "Longueur du domaine", IsDomainIP: "Adresse IP",
  TLDLength: "Longueur du TLD", NoOfSubDomain: "Sous-domaines", HasObfuscation: "Obfuscation",
  NoOfObfuscatedChar: "Caractères obfusqués", ObfuscationRatio: "Ratio d'obfuscation",
  NoOfLettersInURL: "Lettres", LetterRatioInURL: "Proportion de lettres", NoOfDegitsInURL: "Chiffres",
  DegitRatioInURL: "Proportion de chiffres", NoOfEqualsInURL: "Signes =", NoOfQMarkInURL: "Points d'interrogation",
  NoOfAmpersandInURL: "Esperluettes &", NoOfOtherSpecialCharsInURL: "Autres caractères spéciaux",
  SpacialCharRatioInURL: "Proportion de caractères spéciaux", IsHTTPS: "HTTPS", TLD: "Extension (TLD)"
};
const oui = v => v ? "oui" : "non";

function afficher(url, d) {
  const mauvais = d.verdict === "phishing";
  const carte = document.getElementById("carte");
  carte.className = "carte " + (mauvais ? "bad" : "ok");
  document.getElementById("titre-verdict").textContent = mauvais ? "⚠️ URL probablement du phishing" : "✅ URL probablement légitime";
  document.getElementById("texte-verdict").textContent = mauvais
    ? `Confiance du modèle : ${(d.confiance * 100).toFixed(1)} %. Ne saisis aucun identifiant ni mot de passe sur ce site.`
    : `Confiance du modèle : ${(d.confiance * 100).toFixed(1)} %. Reste toujours attentif avant de saisir des informations sensibles.`;
  document.getElementById("url-analysee").textContent = url;
  document.getElementById("pourcentage").textContent = (d.risque * 100).toFixed(1) + " %";
  zone.hidden = false;
  requestAnimationFrame(() => {
    document.getElementById("aiguille").style.transform = `rotate(${-90 + d.risque * 180}deg)`;
  });

  const c = d.caracteristiques;
  const principales = [["URLLength", c.URLLength], ["DomainLength", c.DomainLength], ["NoOfSubDomain", c.NoOfSubDomain],
    ["IsHTTPS", oui(c.IsHTTPS)], ["NoOfDegitsInURL", c.NoOfDegitsInURL], ["NoOfOtherSpecialCharsInURL", c.NoOfOtherSpecialCharsInURL],
    ["IsDomainIP", oui(c.IsDomainIP)], ["TLD", c.TLD]];
  document.getElementById("puces").innerHTML = principales
    .map(([k, v]) => `<span class="puce">${LIBELLES[k]} : <b>${v}</b></span>`).join("");
  document.getElementById("table-carac").innerHTML = Object.entries(c)
    .map(([k, v]) => `<tr><td>${LIBELLES[k] || k}</td><td>${typeof v === "number" && !Number.isInteger(v) ? v.toFixed(3) : v}</td></tr>`).join("");
  zone.scrollIntoView({ behavior: "smooth", block: "start" });
}

formulaire.addEventListener("submit", async e => {
  e.preventDefault();
  const url = champ.value.trim();
  if (!url) { champ.focus(); return; }
  bouton.disabled = true; bouton.textContent = "Analyse…";
  try {
    const r = await fetch("/api/analyser", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
    const d = await r.json();
    if (!r.ok) throw new Error(d.erreur || "Erreur");
    document.getElementById("aiguille").style.transition = "none";
    document.getElementById("aiguille").style.transform = "rotate(-90deg)";
    void document.getElementById("aiguille").offsetWidth;
    document.getElementById("aiguille").style.transition = "";
    afficher(url, d);
  } catch (err) { alert(err.message); }
  finally { bouton.disabled = false; bouton.textContent = "Analyser"; }
});
