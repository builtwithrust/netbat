// The Updates section: <div id="updates" data-name="NetBat" data-note="..." data-badge="openAbout"></div>
// data-note: what a restart costs, shown when the tool updates by itself. data-badge: the button that leads here.
/** What to show for a status from the update crate. */
export function view(status, name) {
  const { check, install, checkedAt, found, busy, message, failed } = status;
  const date = new Date(checkedAt * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });
  return {
    idle: !busy,
    message: busy ?? message ?? "",
    failed,
    checked: checkedAt ? `Last checked ${date}` : "Not checked yet",
    offer: found && !busy ? `${name} ${found} is available.` : "",
    showInstall: check !== "never",
    showNote: check !== "never" && install === "auto",
  };
}

const box = globalThis.document?.getElementById("updates");
const tauri = globalThis.window?.__TAURI__;
if (box && tauri) {
  const { name, note, badge } = box.dataset;
  box.innerHTML = `
    <h3>Updates</h3>
    <div class="updates-choices">
      <label>Check for a new version
        <select data-u="check"><option value="never">Never</option><option value="weekly">Every week</option><option value="monthly">Every month</option></select>
      </label>
      <label data-u="installRow">When there is one
        <select data-u="install"><option value="manual">Wait until I click</option><option value="auto">Update by itself</option></select>
      </label>
    </div>
    <p class="updates-note" data-u="note"></p>
    <div class="updates-line"><button type="button" data-u="checkNow">Check now</button><span class="updates-note" data-u="checked"></span></div>
    <div class="updates-line" data-u="offerRow"><span data-u="offer"></span><button type="button" class="updates-go" data-u="installNow">Update and restart</button></div>
    <p class="updates-message" data-u="message" role="status"></p>
    <p class="updates-note">Checking asks GitHub for the newest version number. Nothing about you or your network is sent.</p>`;
  const el = Object.fromEntries([...box.querySelectorAll("[data-u]")].map((e) => [e.dataset.u, e]));
  const leadsHere = document.getElementById(badge);
  const title = leadsHere?.title;

  function show(status) {
    const v = view(status, name);
    el.check.value = status.check;
    el.install.value = status.install;
    el.installRow.hidden = !v.showInstall;
    el.note.textContent = note || "";
    el.note.hidden = !note || !v.showNote;
    el.checkNow.disabled = el.installNow.disabled = !v.idle;
    el.checked.textContent = v.checked;
    el.offer.textContent = v.offer;
    el.offerRow.hidden = !v.offer;
    el.message.textContent = v.message;
    el.message.hidden = !v.message;
    el.message.classList.toggle("failed", v.failed);
    if (leadsHere) {
      leadsHere.classList.toggle("updates-badge", !!status.found);
      leadsHere.title = status.found ? "Update available" : title;
    }
  }

  const { invoke } = tauri.core;
  const choose = () => invoke("update_choose", { check: el.check.value, install: el.install.value });
  el.check.onchange = choose;
  el.install.onchange = choose;
  el.checkNow.onclick = () => invoke("update_action", { action: "check" });
  el.installNow.onclick = () => invoke("update_action", { action: "install" });
  tauri.event.listen("update-status", (event) => show(event.payload)).then(() => invoke("update_status")).then(show);
}
