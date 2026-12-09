const el = (id) => document.getElementById(id);
let steps = [];
let cursor = 0;

function renderPlaintexts(bit) {
  const {state, modified} = steps[0];
  const changedByte = Math.floor(bit / 8);
  for (const [id, bytes] of [["plaintext-before", state], ["plaintext-after", modified]]) {
    el(id).replaceChildren(...bytes.map((byte, index) => {
      const pair = document.createElement(index === changedByte ? "mark" : "span");
      pair.textContent = byte.toString(16).padStart(2, "0");
      return pair;
    }));
  }
  const binary = (byte) => byte.toString(2).padStart(8, "0");
  el("bit-change").textContent = "Bit " + bit + " changes byte " + (changedByte + 1)
    + " from " + binary(state[changedByte]) + " to " + binary(modified[changedByte]) + ".";
}

function renderMatrix(id, values, other) {
  const cells = [];
  for (let row = 0; row < 4; row++) {
    for (let col = 0; col < 4; col++) {
      const index = col * 4 + row;
      const cell = document.createElement("span");
      cell.textContent = values[index].toString(16).padStart(2, "0");
      if (values[index] !== other[index]) {
        cell.className = "different";
        cell.setAttribute("aria-label", cell.textContent + " differs");
      }
      cells.push(cell);
    }
  }
  el(id).replaceChildren(...cells);
}

function show(index) {
  cursor = Math.max(0, Math.min(steps.length - 1, index));
  const step = steps[cursor];
  el("operation").textContent = step.round_number < 0
    ? step.operation : "Round " + step.round_number + " · " + step.operation;
  el("explanation").textContent = step.explanation;
  el("distance").textContent = step.distance + " / 128 bits differ";
  el("counter").textContent = (cursor + 1) + " / " + steps.length;
  el("seek").value = cursor;
  el("reset").disabled = el("previous").disabled = cursor === 0;
  el("finish").disabled = el("next").disabled = cursor === steps.length - 1;
  renderMatrix("original", step.state, step.modified);
  renderMatrix("modified", step.modified, step.state);
}

function renderRounds() {
  const bars = [];
  steps.forEach((step, index) => {
    if (steps[index + 1]?.round_number === step.round_number) return;
    const label = step.round_number < 0 ? "Input" : "R" + step.round_number;
    const button = document.createElement("button");
    button.type = "button";
    button.setAttribute("aria-label", label + ", " + step.distance + " bits differ");
    const track = document.createElement("span");
    track.className = "track";
    const bar = document.createElement("span");
    bar.style.height = (step.distance / 128 * 100) + "%";
    track.append(bar);
    button.append(String(step.distance), track, label);
    button.addEventListener("click", () => show(index));
    bars.push(button);
  });
  el("rounds").replaceChildren(...bars);
}

const form = el("experiment");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = form.querySelector("button");
  submit.disabled = true;
  el("error").hidden = true;
  el("results").hidden = true;
  const bit = Number(el("bit").value);
  try {
    const response = await fetch("/api/compare", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({plaintext: el("plaintext").value, key: el("key").value,
                            bit})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    steps = data.steps;
    renderPlaintexts(bit);
    el("seek").max = steps.length - 1;
    el("first").textContent = data.ciphertexts[0];
    el("second").textContent = data.ciphertexts[1];
    el("keys").replaceChildren(...data.roundKeys.map((key) => {
      const item = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = key;
      item.append(code);
      return item;
    }));
    renderRounds();
    show(0);
    el("results").hidden = false;
  } catch (error) {
    el("error").textContent = error.message;
    el("error").hidden = false;
  } finally {
    submit.disabled = false;
  }
});
el("reset").onclick = () => show(0);
el("previous").onclick = () => show(cursor - 1);
el("next").onclick = () => show(cursor + 1);
el("finish").onclick = () => show(steps.length - 1);
el("seek").oninput = (event) => show(Number(event.target.value));
form.requestSubmit();
