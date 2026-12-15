import { useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';

interface EmojiEntry {
  char: string;
  keywords: string;
}

interface EmojiCategory {
  id: string;
  label: string;
  icon: string;
  items: EmojiEntry[];
}

const EMOJI_CATEGORIES: EmojiCategory[] = [
  {
    id: 'frequent',
    label: '常用',
    icon: '⭐',
    items: [
      { char: '😀', keywords: '笑 开心 smile grin' },
      { char: '😂', keywords: '笑哭 哈哈 joy laugh' },
      { char: '😊', keywords: '微笑 开心 blush happy' },
      { char: '😍', keywords: '爱心 喜欢 love heart eyes' },
      { char: '🤔', keywords: '思考 想想 think hmm' },
      { char: '😅', keywords: '尴尬 汗 sweat smile' },
      { char: '😭', keywords: '大哭 难过 cry sob' },
      { char: '🥳', keywords: '庆祝 派对 party celebrate' },
      { char: '👍', keywords: '赞 好的 同意 thumbs up ok' },
      { char: '👎', keywords: '踩 不同意 thumbs down' },
      { char: '👏', keywords: '鼓掌 棒 clap' },
      { char: '🙏', keywords: '谢谢 拜托 感谢 pray thanks' },
      { char: '🤝', keywords: '握手 合作 handshake deal' },
      { char: '👌', keywords: 'OK 没问题 ok' },
      { char: '❤️', keywords: '红心 爱 heart love' },
      { char: '🔥', keywords: '火 热 给力 fire hot' },
      { char: '🚀', keywords: '火箭 发布 上线 rocket launch' },
      { char: '✅', keywords: '完成 通过 对勾 check done' },
      { char: '🎉', keywords: '庆祝 撒花 tada congrats' },
      { char: '💡', keywords: '主意 灵感 灯泡 idea bulb' },
      { char: '🔒', keywords: '加密 锁 安全 lock e2ee' },
      { char: '🛡️', keywords: '安全 盾牌 shield security' },
      { char: '⚡', keywords: '闪电 快速 zap fast' },
      { char: '📌', keywords: '置顶 图钉 pin' },
    ],
  },
  {
    id: 'faces',
    label: '表情',
    icon: '😀',
    items: [
      { char: '😀', keywords: '笑 开心 grin' },
      { char: '😃', keywords: '大笑 smiley' },
      { char: '😄', keywords: '开心 smile' },
      { char: '😁', keywords: '露齿笑 beam' },
      { char: '😆', keywords: '哈哈 laughing' },
      { char: '😅', keywords: '苦笑 汗 sweat' },
      { char: '🤣', keywords: '笑翻 rofl' },
      { char: '😂', keywords: '笑哭 joy' },
      { char: '🙂', keywords: '微笑 slight smile' },
      { char: '😉', keywords: '眨眼 wink' },
      { char: '😊', keywords: '害羞笑 blush' },
      { char: '😇', keywords: '天使 乖 innocent' },
      { char: '🥰', keywords: '幸福 爱 hearts' },
      { char: '😍', keywords: '花痴 heart eyes' },
      { char: '🤩', keywords: '星星眼 崇拜 star struck' },
      { char: '😘', keywords: '飞吻 kiss' },
      { char: '😋', keywords: '好吃 美味 yum' },
      { char: '😜', keywords: '调皮 吐舌 wink tongue' },
      { char: '🤪', keywords: '搞怪 zany' },
      { char: '🤨', keywords: '怀疑 挑眉 eyebrow' },
      { char: '🧐', keywords: '审视 放大镜 monocle' },
      { char: '🤓', keywords: '眼镜 学霸 nerd' },
      { char: '😎', keywords: '墨镜 酷 cool sunglasses' },
      { char: '🥳', keywords: '派对 庆祝 party' },
      { char: '😏', keywords: '得意 smirk' },
      { char: '😒', keywords: '无语 unamused' },
      { char: '🙄', keywords: '白眼 eye roll' },
      { char: '😬', keywords: '尴尬 咬牙 grimace' },
      { char: '😌', keywords: '欣慰 放松 relieved' },
      { char: '😴', keywords: '睡觉 困 sleep' },
      { char: '😷', keywords: '口罩 生病 mask' },
      { char: '🤯', keywords: '震惊 炸裂 mind blown' },
      { char: '😳', keywords: '脸红 惊讶 flushed' },
      { char: '🥺', keywords: '恳求 可怜 pleading' },
      { char: '😢', keywords: '流泪 伤心 cry' },
      { char: '😭', keywords: '大哭 sob' },
      { char: '😤', keywords: '生气 哼 triumph' },
      { char: '😠', keywords: '愤怒 angry' },
      { char: '🤬', keywords: '暴怒 rage' },
      { char: '😱', keywords: '惊恐 吓 scream' },
      { char: '🤗', keywords: '拥抱 抱抱 hug' },
      { char: '🤭', keywords: '偷笑 捂嘴 giggle' },
      { char: '🤫', keywords: '嘘 保密 shush' },
      { char: '🫡', keywords: '敬礼 收到 salute' },
      { char: '🫠', keywords: '融化 社死 melting' },
      { char: '🤖', keywords: '机器人 自动化 robot' },
      { char: '👻', keywords: '幽灵 调皮 ghost' },
      { char: '💀', keywords: '骷髅 笑死 skull' },
    ],
  },
  {
    id: 'gestures',
    label: '手势',
    icon: '👍',
    items: [
      { char: '👋', keywords: '你好 再见 挥手 wave hello bye' },
      { char: '🤚', keywords: '停 举手 raised back hand' },
      { char: '🖐️', keywords: '五指 手掌 hand' },
      { char: '✋', keywords: '举手 停 stop' },
      { char: '👌', keywords: 'OK 好的 ok' },
      { char: '🤌', keywords: '捏手 精准 pinched' },
      { char: '✌️', keywords: '胜利 耶 victory peace' },
      { char: '🤞', keywords: '祈祷 好运 crossed fingers' },
      { char: '🤟', keywords: '爱你 摇滚 love you' },
      { char: '🤙', keywords: '打电话 666 call me' },
      { char: '👈', keywords: '向左 point left' },
      { char: '👉', keywords: '向右 point right' },
      { char: '👆', keywords: '向上 point up' },
      { char: '👇', keywords: '向下 point down' },
      { char: '👍', keywords: '点赞 同意 thumbs up' },
      { char: '👎', keywords: '反对 踩 thumbs down' },
      { char: '✊', keywords: '加油 拳头 fist' },
      { char: '👊', keywords: '碰拳 punch' },
      { char: '👏', keywords: '鼓掌 clap' },
      { char: '🙌', keywords: '欢呼 万岁 raising hands' },
      { char: '🫶', keywords: '比心 感谢 heart hands' },
      { char: '🤝', keywords: '握手 合作 handshake' },
      { char: '🙏', keywords: '感谢 拜托 pray' },
      { char: '💪', keywords: '加油 力量 muscle' },
      { char: '👀', keywords: '围观 看 eyes look' },
      { char: '🧠', keywords: '大脑 思考 brain' },
      { char: '🧑‍💻', keywords: '程序员 开发 敲代码 developer code' },
      { char: '🙋', keywords: '举手 我来 raise hand' },
    ],
  },
  {
    id: 'objects',
    label: '办公与物品',
    icon: '💼',
    items: [
      { char: '💻', keywords: '电脑 笔记本 laptop code' },
      { char: '🖥️', keywords: '显示器 桌面 desktop' },
      { char: '⌨️', keywords: '键盘 keyboard' },
      { char: '📱', keywords: '手机 mobile phone' },
      { char: '🔐', keywords: '密钥 加密 锁 locked key' },
      { char: '🔑', keywords: '钥匙 密钥 key' },
      { char: '🗝️', keywords: '古钥匙 old key' },
      { char: '🛡️', keywords: '安全 防护 shield' },
      { char: '📦', keywords: '打包 发布 package deploy' },
      { char: '🐛', keywords: 'Bug 缺陷 调试 bug' },
      { char: '🔧', keywords: '修复 工具 wrench fix' },
      { char: '⚙️', keywords: '设置 配置 gear settings' },
      { char: '🧪', keywords: '测试 实验 test tube' },
      { char: '📊', keywords: '报表 数据 图表 chart' },
      { char: '📈', keywords: '增长 上升 chart up' },
      { char: '📝', keywords: '文档 笔记 记录 memo doc' },
      { char: '📅', keywords: '日程 会议 日历 calendar meeting' },
      { char: '⏰', keywords: '闹钟 提醒 时间 alarm' },
      { char: '📌', keywords: '置顶 图钉 pin' },
      { char: '📎', keywords: '回形针 附件 paperclip' },
      { char: '☕', keywords: '咖啡 提神 coffee' },
      { char: '🍵', keywords: '茶 休息 tea' },
      { char: '🍕', keywords: '披萨 加班 pizza' },
      { char: '🎂', keywords: '生日 蛋糕 cake birthday' },
      { char: '🎁', keywords: '礼物 gift' },
      { char: '🏆', keywords: '奖杯 冠军 trophy win' },
      { char: '🎯', keywords: '目标 精准 target' },
      { char: '🚀', keywords: '上线 火箭 rocket' },
    ],
  },
  {
    id: 'symbols',
    label: '符号与自然',
    icon: '✨',
    items: [
      { char: '❤️', keywords: '红心 爱 heart' },
      { char: '🧡', keywords: '橙心 orange heart' },
      { char: '💛', keywords: '黄心 yellow heart' },
      { char: '💚', keywords: '绿心 安全 green heart' },
      { char: '💙', keywords: '蓝心 blue heart' },
      { char: '💜', keywords: '紫心 purple heart' },
      { char: '✨', keywords: '闪亮 精华 sparkles' },
      { char: '⭐', keywords: '星星 收藏 star' },
      { char: '🌟', keywords: '闪星 glowing star' },
      { char: '🔥', keywords: '火热 fire' },
      { char: '💥', keywords: '爆炸 冲突 boom' },
      { char: '💯', keywords: '满分 100 hundred' },
      { char: '✅', keywords: '完成 通过 check' },
      { char: '❌', keywords: '错误 拒绝 cross' },
      { char: '⚠️', keywords: '警告 注意 warning' },
      { char: '🚫', keywords: '禁止 封禁 prohibited' },
      { char: '❓', keywords: '疑问 问号 question' },
      { char: '❗', keywords: '重要 感叹号 exclamation' },
      { char: '💬', keywords: '消息 聊天 speech' },
      { char: '🔔', keywords: '通知 铃铛 bell' },
      { char: '🔇', keywords: '静音 mute' },
      { char: '☀️', keywords: '晴天 太阳 sun' },
      { char: '🌙', keywords: '月亮 晚安 moon' },
      { char: '🌈', keywords: '彩虹 rainbow' },
      { char: '🌸', keywords: '樱花 花 blossom' },
      { char: '🍀', keywords: '幸运 四叶草 clover' },
      { char: '🇨🇳', keywords: '中国 国旗 china flag' },
      { char: '🌍', keywords: '地球 世界 globe' },
    ],
  },
];

interface EmojiPickerProps {
  onSelect: (emoji: string) => void;
  onClose: () => void;
}

export function EmojiPicker({ onSelect, onClose }: EmojiPickerProps) {
  const [activeCat, setActiveCat] = useState(EMOJI_CATEGORIES[0].id);
  const [query, setQuery] = useState('');

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return (
        EMOJI_CATEGORIES.find((c) => c.id === activeCat)?.items ??
        EMOJI_CATEGORIES[0].items
      );
    }
    const seen = new Set<string>();
    const results: EmojiEntry[] = [];
    for (const cat of EMOJI_CATEGORIES) {
      for (const item of cat.items) {
        if (seen.has(item.char)) continue;
        if (item.keywords.toLowerCase().includes(q) || item.char.includes(q)) {
          seen.add(item.char);
          results.push(item);
        }
      }
    }
    return results;
  }, [activeCat, query]);

  return (
    <div className="emoji-picker" role="dialog" aria-label="Unicode Emoji 选择器">
      <div className="emoji-picker-top">
        <div className="emoji-search-wrap">
          <Search size={14} className="search-icon" />
          <input
            type="text"
            className="emoji-search-input"
            placeholder="搜索表情..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            autoFocus
          />
          {query && (
            <button
              type="button"
              className="emoji-clear-btn"
              onClick={() => setQuery('')}
              aria-label="清空搜索"
            >
              <X size={13} />
            </button>
          )}
        </div>
        <button
          type="button"
          className="icon-btn icon-btn-sm"
          onClick={onClose}
          aria-label="关闭表情面板"
        >
          <X size={15} />
        </button>
      </div>

      {!query.trim() && (
        <div className="emoji-cats" role="tablist">
          {EMOJI_CATEGORIES.map((cat) => (
            <button
              key={cat.id}
              type="button"
              role="tab"
              aria-selected={activeCat === cat.id}
              className={`emoji-cat-btn${activeCat === cat.id ? ' active' : ''}`}
              onClick={() => setActiveCat(cat.id)}
              title={cat.label}
            >
              <span>{cat.icon}</span>
              <span className="emoji-cat-label">{cat.label}</span>
            </button>
          ))}
        </div>
      )}

      <div className="emoji-grid">
        {filteredItems.length === 0 ? (
          <div className="emoji-empty">未找到匹配的 Emoji</div>
        ) : (
          filteredItems.map((item) => (
            <button
              key={`${activeCat}-${item.char}`}
              type="button"
              className="emoji-cell"
              onClick={() => onSelect(item.char)}
              title={item.keywords}
            >
              {item.char}
            </button>
          ))
        )}
      </div>
    </div>
  );
}
