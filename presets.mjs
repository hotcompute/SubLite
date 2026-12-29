// Stable identifiers let older subscriptions retain their original assignments.
const smartServices = [
 ['ChatGPT','ChatGPT / OpenAI','chatgpt.com openai.com oaistatic.com oaiusercontent.com chat.com'],
 ['Claude','Claude / Anthropic','claude.ai claude.com anthropic.com claudeusercontent.com'],
 ['Gemini','Gemini / Google AI','gemini.google.com aistudio.google.com generativelanguage.googleapis.com ai.google.dev notebooklm.google.com'],
 ['Copilot','Microsoft / GitHub Copilot','copilot.microsoft.com githubcopilot.com copilot.github.com'],
 ['AI','其他人工智能 · Grok 等','perplexity.ai grok.com x.ai poe.com huggingface.co'],
 ['Netflix','奈飞 · Netflix','netflix.com netflix.net nflxvideo.net nflximg.net nflximg.com nflxso.net nflxext.com'],
 ['Disney','迪士尼 · Disney+ / Hulu','disneyplus.com disney-plus.net dssott.com bamgrid.com hulu.com huluim.com hulustream.com'],
 ['YouTube','油管视频 · YouTube','youtube.com youtube-nocookie.com youtu.be ytimg.com googlevideo.com youtubei.googleapis.com youtube.googleapis.com'],
 ['PrimeVideo','亚马逊视频','primevideo.com amazonvideo.com aiv-cdn.net aiv-delivery.net'],
 ['Max','华纳影视 · HBO Max','max.com hbomax.com hbo.com hbomaxcdn.com'],
 ['Spotify','音乐串流 · Spotify','spotify.com scdn.co spotifycdn.com spotifycdn.net'],
 ['TikTok','海外短视频 · TikTok','tiktok.com tiktokv.com tiktokcdn.com tiktokcdn-us.com muscdn.com'],
 ['Twitch','游戏直播 · Twitch','twitch.tv ttvnw.net jtvnw.net twitchcdn.net'],
 ['Telegram','电报消息 · Telegram','telegram.org telegram.me t.me telegra.ph telesco.pe'],
 ['Social','社交与通讯','x.com twitter.com twimg.com discord.com discord.gg discordapp.com discordapp.net instagram.com cdninstagram.com facebook.com fbcdn.net whatsapp.com whatsapp.net reddit.com redd.it'],
 ['Developer','GitHub / 开发工具','github.com github.io githubassets.com githubusercontent.com gitlab.com npmjs.org npmjs.com docker.com docker.io pypi.org pythonhosted.org'],
 ['Google','谷歌服务','google.com googleapis.com googleusercontent.com gstatic.com google.co.jp google.com.hk gmail.com google.dev'],
 ['Games','Steam / Epic 游戏','steampowered.com steamcommunity.com steamstatic.com epicgames.com unrealengine.com'],
 ['Apple','苹果服务','apple.com icloud.com icloud-content.com mzstatic.com aaplimg.com','直连'],
 ['ChinaMedia','国内影音','bilibili.com bilibili.tv bilivideo.com hdslb.com b23.tv iqiyi.com qiyi.com youku.com douyin.com douyinvod.com music.163.com','直连'],
 ['China','国内常用网站','cn baidu.com bdstatic.com qq.com weixin.com wechat.com taobao.com tmall.com alipay.com alicdn.com jd.com 360buyimg.com zhihu.com zhimg.com weibo.com sinaimg.com xiaohongshu.com xhscdn.com meituan.com amap.com deepseek.com','直连']
]
export const smartServiceDomains = new Map(smartServices.map(([group, , domains]) => [group, domains.split(" ")]));

export const supported = [
  "URI", "Base64", "Mihomo / Clash", "Stash", "sing-box", "Surge",
  "Shadowrocket", "Quantumult X", "Loon", "Xray",
];
export const autoSubscriptionFormat = "auto";

export const smartCatalog = supported
  .filter((fmt) => fmt !== "URI" && fmt !== "Base64")
  .flatMap((fmt) => smartServices.map(([group, name, , policy = "代理"]) => {
    const suffixes = smartServiceDomains.get(group);
    const yaml = fmt === "Stash" || fmt === "Mihomo / Clash";
    const qx = fmt === "Quantumult X";
    const content = fmt === "sing-box"
      ? JSON.stringify({ version: 1, rules: [{ domain_suffix: suffixes }] })
      : (yaml ? "payload:\n" : "") + suffixes.map((suffix) =>
          (yaml ? "  - " : "") + (qx ? "HOST-SUFFIX," : "DOMAIN-SUFFIX,") + suffix
            + (qx ? (policy === "直连" ? ",DIRECT" : ",PROXY") : ""),
        ).join("\n");
    return {
      id: "smart-" + fmt + "-" + group, group, name, fmt, content,
      kind: "智能分流 · " + suffixes.length + " 个域名", policy,
    };
  }));

export function smartBindings(fmt) {
  return smartCatalog.filter((rule) => rule.fmt === fmt)
    .map((rule) => ({ id: rule.id, target: rule.policy, policy: rule.policy }));
}

export function subscriptionTemplate(sub, fmt) {
  if (fmt === "URI" || fmt === "Base64") return "仅节点";
  return sub.rulesByFormat?.[fmt] || (fmt === sub.fmt && sub.rule) || "智能分流";
}
