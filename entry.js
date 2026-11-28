const status = document.getElementById("status");

function replyFrom(worker, payload) {
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const timeout = setTimeout(() => {
      channel.port1.close();
      reject(new Error("连接超时，请重新打开邀请链接。"));
    }, 18000);
    channel.port1.onmessage = (event) => {
      clearTimeout(timeout);
      channel.port1.close();
      if (event.data?.ok) resolve();
      else reject(new Error("请使用收到的完整邀请链接。"));
    };
    worker.postMessage(payload, [channel.port2]);
  });
}

async function unlock() {
  const token = location.hash.slice(1);
  if (token && !/^[a-f0-9]{64}$/.test(token))
    throw new Error("邀请链接不完整。");
  if (!("serviceWorker" in navigator))
    throw new Error(
      "请在 Chrome、Edge、Safari 或 Firefox 的常规窗口中打开邀请链接。",
    );
  const registration = await navigator.serviceWorker.register("./unlock-sw.js");
  const ready = await navigator.serviceWorker.ready;
  const worker = registration.active ?? ready.active;
  if (!worker) throw new Error("解锁入口尚未就绪，请刷新。");
  await replyFrom(
    worker,
    token ? { action: "open", token } : { action: "resume" },
  );
  history.replaceState(null, "", "./");
  location.replace("./play/");
}

unlock().catch((error) => {
  status.textContent = error.message;
});
