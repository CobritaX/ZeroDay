const audio = document.getElementById("bg-audio");
const volume = document.getElementById("volume");
const notice = document.getElementById("privacy-note");
const matrix = document.querySelector(".matrix");
const apiBase = document.body.dataset.apiBase || "";
const apiUrl = apiBase ? `${apiBase.replace(/\/$/, "")}/api/click` : "/api/click";

const toSafeNumber = (value, min, max) => {
  const num = Number(value);
  if (!Number.isFinite(num)) return null;
  if (num < min) return min;
  if (num > max) return max;
  return num;
};

const getClientInfo = () => {
  const platform =
    navigator.userAgentData?.platform || navigator.platform || "";
  const timezone =
    Intl.DateTimeFormat().resolvedOptions().timeZone || "";

  return {
    platform,
    language: navigator.language || "",
    timezone,
    screen: {
      width: window.screen?.width || null,
      height: window.screen?.height || null,
      dpr: toSafeNumber(window.devicePixelRatio, 0.5, 8)
    },
    memoryGB: toSafeNumber(navigator.deviceMemory, 0, 128),
    cores: toSafeNumber(navigator.hardwareConcurrency, 0, 256),
    touchPoints: toSafeNumber(navigator.maxTouchPoints, 0, 20)
  };
};

const clientInfo = getClientInfo();

const sendClick = async (eventName) => {
  try {
    await fetch(apiUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event: eventName || "click", client: clientInfo })
    });
  } catch {
    // No bloquear la experiencia si falla el tracking.
  }
};

audio.volume = Number(volume.value) / 100;

const tryPlay = () => {
  const result = audio.play();
  if (result && typeof result.catch === "function") {
    result.catch(() => {
      audio.muted = true;
    });
  }
};

tryPlay();

const unlockAudio = () => {
  audio.muted = false;
  tryPlay();
  if (notice) notice.hidden = true;
};

document.addEventListener("pointerdown", unlockAudio, { once: true });
document.addEventListener("keydown", unlockAudio, { once: true });
document.addEventListener("click", () => sendClick("click"));

const randomDigits = () => {
  const length = 1 + Math.floor(Math.random() * 4);
  let result = "";
  for (let i = 0; i < length; i += 1) {
    result += Math.floor(Math.random() * 10);
  }
  return result;
};

const initMatrix = () => {
  if (!matrix) return;
  const count = 72;
  for (let i = 0; i < count; i += 1) {
    const digit = document.createElement("span");
    const size = 10 + Math.random() * 18;
    const duration = 7 + Math.random() * 12;
    const delay = -Math.random() * duration;

    digit.textContent = randomDigits();
    digit.style.left = `${Math.random() * 100}vw`;
    digit.style.top = `${Math.random() * 100}vh`;
    digit.style.fontSize = `${size}px`;
    digit.style.opacity = (0.2 + Math.random() * 0.6).toFixed(2);
    digit.style.animationDuration = `${duration}s`;
    digit.style.animationDelay = `${delay}s`;

    digit.addEventListener("animationiteration", () => {
      digit.textContent = randomDigits();
      digit.style.left = `${Math.random() * 100}vw`;
      digit.style.top = `${Math.random() * 100}vh`;
    });

    matrix.appendChild(digit);
  }
};

initMatrix();

volume.addEventListener("input", (event) => {
  audio.muted = false;
  audio.volume = Number(event.target.value) / 100;
});
