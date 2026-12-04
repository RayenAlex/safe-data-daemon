"""Chinese person name detection, trimming, nickname/title cues, and 1,600+ zhdict filtering.

Ported from Magpie's `internal/redact/zhname.go` and `zhdict.txt`.
"""

from __future__ import annotations

import unicodedata
from typing import Sequence

ZH_SURNAMES: str = (
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖萧田董袁潘于蒋蔡余杜叶程苏魏吕"
    "丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付傅方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃"
    "武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮"
    "柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉"
    "缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师仇栾隋商刁沙荣巫寇桑郎"
    "甄丛仲虞敖巩佘池查麻苑迟邝"
)

ZH_COMPOUND_SURNAMES: tuple[str, ...] = (
    "欧阳", "司马", "上官", "诸葛", "东方", "皇甫", "尉迟", "公孙",
    "慕容", "令狐", "司徒", "夏侯", "长孙", "宇文", "轩辕", "端木",
    "独孤", "南宫", "西门", "钟离", "呼延", "申屠", "闻人", "澹台",
    "拓跋", "万俟",
)

ZH_NICK_SURNAMES: str = (
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖萧田董袁潘蒋蔡杜叶程苏魏吕丁沈姚卢"
    "姜崔钟谭陆汪范金廖贾夏方邹孟熊秦江薛段雷侯史陶贺顾毛郝龚邵钱严武戴孔汤"
)

ZH_NOT_GIVEN: str = (
    "的了在是和与跟同说他她它我你您们这那个不也都就还把被给到对从向为以等及或并而吗呢吧啊去来有没要会能让"
    "请已将再又很更最先后上下里外时年日号发打回写问讲叫找用做看想知道得地着过之其此每各某该所反表认提负"
)

ZH_WORDS: frozenset[str] = frozenset({
    "张量", "张开", "张贴", "高度", "高效", "高级", "高速", "高亮", "高手", "高兴", "王国", "王者",
    "黄河", "黄色", "方法", "方向", "方式", "方案", "方便", "方面", "程序", "程度", "温度", "白色",
    "金额", "金融", "江湖", "石头", "马上", "周期", "周末", "周围", "周边", "文件", "文本", "文档",
    "文字", "文章", "余额", "安全", "安装", "安排", "钱包", "叶子", "毛病", "毛利", "毛重", "毛坯",
    "毛巾", "毛衣", "万一", "雷达", "宋体", "常量", "常用", "常见", "向量", "向上", "全部", "全局",
    "全面", "史上", "易用", "武器", "时间", "时候", "明天", "明确", "明白", "任何", "任务", "任意",
    "华为", "管理", "简单", "简介", "范围", "许多", "许可", "包括", "包含", "关于", "关系", "关闭",
    "连接", "成功", "成为", "应用", "应该", "单位", "单元", "单独", "司机", "车辆", "车子", "路径",
    "路由", "林业", "龙头", "柏林", "米饭", "宁可", "师傅", "老师", "老板", "老婆", "老公", "老家",
    "小时", "小心", "小说", "小姐", "小孩", "小组", "周一", "周二", "周三", "周四", "周五", "周六",
    "周日", "周天", "文案", "文风", "文化", "文学", "文明", "文献", "文法", "文具", "方块", "方针",
    "方程", "方框", "关键", "关注", "关联", "关心", "关掉", "项目", "成本", "成员", "成果", "成绩",
    "成熟", "成就", "解决", "解析", "解释", "解码", "段落", "章节", "颜色", "蓝色", "查询", "查看",
    "查找", "单词", "单个", "单击", "包装", "包名", "时区", "时长", "时段", "时刻", "时代", "季度",
    "严格", "严重", "曾经", "麻烦", "安卓", "谷歌", "常规", "常数", "边框", "边界", "边缘", "付费",
    "付款", "路线", "简洁", "简历", "简化", "范例", "游戏", "游客", "商品", "商店", "商业", "左边",
    "左侧", "焦点", "毕竟", "尚未", "陆续", "连续", "连线", "林间", "林区", "谢谢", "顾客", "顾问",
    "房间", "房子", "高端", "高层", "古代", "古典", "农业", "司法", "施工", "卫生", "荣誉", "宗旨",
    "齐全", "凌晨", "冷却", "蒙版", "曲线", "黄金", "白天", "白板", "白名", "金钱", "石油", "夏天",
    "夏季", "唐朝", "宋朝", "秦朝", "申请", "符号", "景色", "费用", "舒服", "辛苦", "纪律", "席位",
    "车间", "管道", "何时", "何况", "于是", "余下", "杜绝", "罗列", "程式", "叶片", "涂层", "沙发",
    "池子", "巩固", "迟到", "仲裁", "钟点", "钟表", "向导", "史诗", "易懂", "马路", "马虎", "汤汁",
    "朱红", "阳光", "任职", "董事", "边距", "边栏", "尚需",
})

_ZH_DICT_RAW: str = """
丁卯 万一 万万 万丈 万个 万事 万亩 万份 万余 万元 万分 万千 万历 万台 万名 万向 万吨 万国 万块 万多
万头 万安 万家 万尾 万山 万岁 万州 万年 万户 万斤 万方 万民 万物 万种 万米 万线 万股 万能 万辆 万里
万镑 丛中 丛书 严刑 严加 严厉 严守 严家 严密 严寒 严峻 严惩 严整 严明 严格 严禁 严肃 严谨 严酷 严重
于是 仇人 仇家 仇恨 仇敌 仇视 付出 付款 付给 付费 仲裁 任一 任何 任免 任务 任命 任性 任意 任教 任期
任用 任由 任职 何不 何为 何事 何人 何以 何其 何况 何在 何地 何处 何如 何妨 何尝 何必 何故 何方 何日
何时 何来 何止 何物 何用 何种 何等 何者 何苦 何门 余万 余下 余个 余亩 余名 余地 余处 余孽 余家 余年
余座 余暇 余次 余种 余篇 余米 余脉 余部 余额 党人 党内 党务 党员 党团 党外 党委 党建 党性 党政 党校
党派 党章 党籍 党组 党部 党项 党风 全书 全会 全体 全党 全军 全力 全区 全县 全国 全场 全城 全境 全天
全套 全家 全局 全岛 全州 全市 全年 全息 全数 全文 全新 全景 全权 全村 全校 全歼 全民 全然 全班 全球
全盘 全盛 全省 全真 全称 全程 全线 全美 全胜 全能 全营 全身 全邦 全部 全都 全长 全队 全集 全面 全额
兰州 兰湖 关上 关东 关中 关乎 关于 关内 关切 关口 关外 关头 关山 关岛 关心 关押 关机 关注 关照 关爱
关税 关系 关联 关节 关键 关门 关闭 关隘 农业 农事 农产 农作 农具 农历 农场 农夫 农奴 农学 农家 农工
农庄 农户 农机 农村 农林 农民 农牧 农用 农田 农舍 农药 农行 冷冻 冷却 冷峻 冷战 冷暖 冷气 冷水 冷淡
冷漠 冷落 冷酷 冷门 冷静 冷风 凌乱 凌晨 包办 包厢 包含 包围 包头 包子 包容 包庇 包扎 包抄 包括 包揽
包机 包袱 包装 包裹 包谷 包金 华东 华中 华人 华侨 华北 华南 华夏 华山 华沙 华灯 华美 华表 华里 卓著
单一 单个 单产 单人 单价 单位 单体 单元 单兵 单刀 单单 单发 单向 单子 单层 单性 单打 单据 单板 单果
单独 单科 单纯 单薄 单行 单词 单调 单身 单项 卫兵 卫国 卫士 卫校 卫生 卫视 卫队 古书 古人 古今 古代
古典 古史 古国 古城 古堡 古墓 古尸 古山 古巴 古怪 古时 古月 古朴 古物 古玩 古称 古籍 古诗 古迹 古道
古都 古镇 史书 史事 史册 史学 史家 史料 史籍 史记 叶片 叶酸 司令 司机 司法 司长 吉他 吉凶 吉利 吉安
向上 向下 向前 向导 向往 向来 向着 向量 吴县 吴国 周一 周三 周二 周五 周代 周六 周刊 周到 周四 周围
周家 周岁 周年 周报 周日 周易 周朝 周期 周末 周济 周游 周身 周边 周遭 周长 唐代 唐初 唐宋 唐朝 商丘
商业 商人 商代 商会 商务 商周 商品 商场 商城 商埠 商定 商家 商州 商店 商报 商旅 商朝 商机 商标 商用
商界 商船 商讨 商议 商谈 商贩 商贸 商贾 商量 喻示 夏代 夏天 夏季 夏日 夏秋 夏至 孔隙 孟买 季度 季节
季风 宁夏 宁愿 宁波 宁海 安上 安乐 安乡 安于 安全 安内 安南 安国 安好 安宁 安定 安家 安居 安庆 安徽
安心 安息 安慰 安排 安插 安放 安歇 安生 安睡 安稳 安置 安葬 安装 安西 安设 安详 安身 安阳 安陆 安顿
宋代 宋朝 宗亲 宗室 宗师 宗教 宗族 宗旨 宗法 宗派 宫中 宫内 宫刑 宫墙 宫女 宫室 宫廷 宫灯 宫里 宫门
宫颈 尚且 尚书 尚可 尚存 尚无 尚有 尚未 尤为 尤其 屈从 屈服 屈辱 岳家 左侧 左右 左岸 左手 左派 左眼
左脚 左腿 左臂 左路 左边 左近 左首 巩固 巫山 巫术 师从 师团 师大 师妹 师弟 师徒 师法 师父 师资 师部
师长 师门 师院 席位 席卷 席间 常事 常人 常任 常住 常例 常务 常委 常山 常州 常常 常年 常态 常数 常有
常温 常熟 常理 常用 常绿 常见 常规 常设 常识 常量 常驻 庄上 庄严 庄家 庄稼 庄重 应为 应从 应付 应允
应力 应变 应城 应声 应天 应对 应届 应当 应征 应得 应急 应战 应承 应收 应有 应用 应答 应考 应聘 应试
应该 应选 应邀 应酬 庞大 张掖 徐州 徐海 成为 成书 成交 成亲 成人 成份 成例 成倍 成像 成全 成分 成功
成化 成名 成员 成品 成因 成型 成天 成套 成婚 成家 成就 成年 成形 成才 成排 成效 成文 成方 成本 成果
成法 成熟 成片 成立 成绩 成群 成色 成虫 成行 成规 成语 成败 成都 成长 房东 房中 房事 房产 房价 房县
房基 房子 房屋 房租 房管 房舍 房贷 房里 房门 房间 房顶 文中 文书 文人 文件 文体 文凭 文化 文史 文坛
文字 文学 文官 文帝 文库 文摘 文教 文本 文档 文汇 文物 文献 文理 文盲 文科 文秘 文稿 文章 文笔 文职
文联 文臣 文艺 文言 文选 文采 文集 文革 文风 方丈 方位 方便 方剂 方可 方向 方圆 方城 方士 方始 方子
方式 方形 方才 方案 方桌 方法 方略 方砖 方程 方言 方针 方阵 方面 施主 施加 施展 施工 施放 施用 施肥
施行 时下 时事 时人 时代 时任 时会 时候 时值 时光 时分 时刻 时尚 时局 时常 时报 时政 时数 时日 时时
时期 时机 时段 时空 时而 时节 时装 时辰 时速 时针 时钟 时间 时限 时隔 易于 易趣 景仰 景区 景山 景气
景点 景物 景致 景色 景观 景象 曲子 曲折 曲牌 曲率 曲目 曲线 曲艺 曲调 曲酒 曲阜 曲面 曾经 朱漆 林业
林中 林区 林地 林场 林带 查出 查办 查处 查封 查找 查看 查禁 查获 查询 查问 查阅 柳州 柴油 柴火 柴草
梅毒 樊城 欧亚 欧元 欧拉 欧洲 欧盟 欧美 武人 武力 武器 武士 武备 武大 武学 武官 武将 武当 武昌 武术
武汉 武职 武艺 武装 武警 武陵 段落 殷墟 毕业 毕生 毕竟 毛尖 毛毯 毛病 毛皮 毛笔 毛色 毛衣 毛钱 江东
江中 江北 江南 江口 江城 江夏 江山 江岸 江州 江底 江心 江户 江段 江水 江汉 江河 江流 江浙 江海 江淮
江湖 江猪 江苏 江西 江豚 江边 江道 江都 江阴 江陵 江面 池塘 池河 沈阳 沙俄 沙包 沙发 沙口 沙咀 沙哑
沙土 沙地 沙场 沙子 沙市 沙沙 沙河 沙洲 沙湖 沙湾 沙漠 沙鱼 涂料 温和 温存 温室 温州 温差 温带 温度
温情 温暖 温柔 温水 温热 温饱 游丝 游乐 游人 游击 游动 游历 游子 游客 游戏 游泳 游牧 游玩 游离 游船
游艇 游艺 游荡 游行 游街 游览 游记 游说 游走 焦急 焦灼 焦炭 焦点 焦虑 焦躁 牛奶 牛市 牛皮 牛筋 牛肉
牛角 牛车 王位 王国 王室 王家 王牌 王者 甘心 甘愿 甘油 甘泉 甘肃 甘草 甘蔗 甘薯 甘露 田产 田亩 田地
田径 田里 田间 申办 申报 申明 申花 申诉 申请 申购 申辩 申述 白人 白垩 白夜 白天 白嫩 白家 白带 白族
白日 白果 白河 白洋 白浪 白眼 白纸 白脸 白色 白花 白菜 白蚁 白衣 白话 白酒 白金 白面 白须 白马 白骨
盛产 盛京 盛会 盛况 盛名 盛唐 盛大 盛宴 盛开 盛情 盛行 盛装 石人 石像 石兽 石刻 石化 石匠 石器 石块
石墙 石墨 石壁 石头 石子 石安 石室 石屋 石山 石料 石板 石栏 石桥 石棉 石棺 石榴 石河 石油 石湖 石灰
石碑 石窟 石经 石膏 石门 石雕 石首 祝愿 秦代 秦国 秦朝 秦河 秦腔 程序 程度 程式 章法 章程 章节 童年
童装 童话 符号 符合 简介 简便 简化 简单 简历 简史 简明 简易 简朴 简洁 简略 简直 简短 简称 简练 简要
简陋 管事 管制 管委 管子 管家 管带 管待 管教 管束 管理 管用 管线 管辖 管道 米业 米兰 米饭 纪事 纪委
纪实 纪年 纪录 纪律 纪念 纪检 纪要 罗列 罗城 罗家 罗山 罗马 肖像 胡乱 胡须 舒坦 舒展 舒张 舒服 舒畅
舒缓 舒适 芦花 芦苇 苏丹 苏俄 苏共 苏北 苏区 苏南 苏宁 苏州 苏打 苏木 苏联 苗族 苗条 范例 范围 荣辱
莫不 莫名 莫大 莫非 萧条 董事 董家 蒙住 蒙受 蒙古 蒙面 蒲团 蓝牙 蓝色 解体 解决 解冻 解剖 解困 解围
解开 解放 解救 解散 解析 解毒 解法 解答 解脱 解说 解读 解释 解闷 解除 解雇 解题 许下 许久 许多 许家
许愿 许都 许配 谢绝 谢罪 谷主 谷口 谷地 谷城 谷子 谷底 谷物 费力 费劲 费城 费心 费时 费用 费解 路上
路人 路口 路子 路径 路旁 路桥 路段 路灯 路程 路线 路边 路过 路透 路途 路面 车上 车体 车厢 车型 车城
车夫 车子 车底 车牌 车票 车祸 车程 车窗 车站 车臣 车身 车轮 车载 车辆 车道 车里 车长 车门 车间 车队
车马 车骑 辛劳 辛苦 辛辣 辛酸 边上 边区 边塞 边境 边沿 边界 边疆 边线 边缘 边防 边际 边陲 连任 连发
连同 连城 连声 连夜 连天 连带 连年 连忙 连接 连日 连环 连累 连线 连结 连续 连绵 连连 连通 连锁 连长
连队 迟到 迟早 迟疑 迟缓 迟迟 迟钝 邓州 邢台 郑州 郑重 金丝 金代 金价 金元 金兵 金冠 金华 金发 金台
金国 金城 金奖 金子 金属 金川 金币 金文 金星 金条 金牌 金牙 金矿 金箔 金色 金花 金蛇 金蝶 金融 金质
金轮 金边 金针 金钱 金银 金铺 金锣 金门 金额 金鱼 金鸡 钟头 钟情 钟表 钱塘 钱币 阳台 阳城 阳子 阳府
阳性 阳极 阳气 阳痿 陆上 陆地 陆战 陆续 陆路 陶器 陶片 陶瓷 隋代 隋唐 隋朝 雷击 雷州 雷电 韩国 韩语
项目 项链 顾及 顾念 顾虑 颜料 颜色 颜面 马上 马列 马力 马口 马号 马场 马头 马岛 马桶 马脚 马褂 马路
马蹄 马车 马里 骆驼 高一 高下 高中 高举 高于 高亢 高产 高价 高位 高低 高傲 高兴 高出 高分 高压 高原
高台 高呼 高唱 高地 高墙 高声 高处 高大 高官 高家 高密 高寒 高尚 高层 高山 高差 高度 高手 高效 高教
高新 高校 高档 高检 高楼 高歌 高法 高涨 高深 高温 高炉 高炮 高点 高程 高空 高端 高等 高粱 高级 高考
高职 高能 高见 高调 高贵 高速 高邮 高铁 高音 高频 高额 高高 高龄 魏国 麦秸 麻将 麻布 麻烦 麻痹 麻糖
麻绳 麻袋 麻雀 黄冈 黄原 黄土 黄埔 黄安 黄家 黄山 黄岛 黄州 黄昏 黄水 黄沙 黄河 黄海 黄牌 黄瓜 黄疸
黄纸 黄色 黄芪 黄花 黄豆 黄连 黄道 黄金 黄陂 黄陵 黄骅 黄鳝 黎族 齐发 齐名 齐国 齐整 齐集 龙井 龙口
龙头 龙山 龙泉 龙眼 龙脉 龙舟 龙船 龙袍 龙门 龙骨
"""

ZH_DICT: frozenset[str] = frozenset(_ZH_DICT_RAW.split())

ZH_COLOURS: frozenset[str] = frozenset("红橙黄绿蓝紫黑白灰褐棕粉赤")
ZH_NOUN_ENDS: frozenset[str] = frozenset(
    "词单字性率值码型键框栏库器类表量度点线层期区图版式页数论员价计费件名夹帧戳"
)

ZH_ROLES: tuple[str, ...] = (
    "客户", "联系人", "作者", "提交者", "审核人", "审批人", "负责人", "经办人",
    "收件人", "发件人", "收货人", "申请人", "报告人", "同事", "姓名", "名字",
    "署名", "签名", "我叫", "他叫", "她叫", "名叫", "叫做", "尊敬的", "亲爱的",
    "致", "@",
)

ZH_BEFORE: tuple[str, ...] = (
    "给", "找", "问", "让", "告诉", "通知", "联系", "抄送", "转给", "交给",
    "一下", "叫", "和", "与", "跟", "说", "请", "我是", "他是", "她是",
)

ZH_AFTER: tuple[str, ...] = (
    "先生", "女士", "小姐", "老师", "同学", "同志", "经理", "总监", "主任",
    "师傅", "医生", "律师", "教授", "博士", "说", "讲", "表示", "认为",
    "反馈", "提到", "提交", "负责", "告诉", "回复", "发", "打", "明天",
    "今天", "昨天", "已经", "他", "她",
)

ZH_ANY_AFTER: tuple[str, ...] = (
    "提交", "负责", "回复", "明天", "今天", "昨天", "已经", "他", "她",
)

ZH_ASK_VERBS: tuple[str, ...] = (
    "问", "找", "叫", "喊", "催", "请", "联系", "通知", "告诉", "提醒",
    "回复", "答复", "拜访", "采访", "抄送", "转告", "感谢", "谢谢", "艾特", "@",
)

ZH_TITLES: tuple[str, ...] = (
    "先生", "女士", "小姐", "老师", "同学", "同志", "经理", "总监", "主任",
    "师傅", "医生", "律师", "教授", "博士",
)

_IS_SURNAME = frozenset(ZH_SURNAMES)
_IS_NICK = frozenset(ZH_NICK_SURNAMES)
_NOT_GIVEN = frozenset(ZH_NOT_GIVEN)
_ZH_FIRSTS = "".join(c[0] for c in ZH_COMPOUND_SURNAMES)
_MAY_START = frozenset(ZH_SURNAMES + _ZH_FIRSTS + "小老")
_JOIN_TOKENS: tuple[str, ...] = ("和", "与", "跟", "及", "、")
_TOTAL_SUFFIX_CHARS = frozenset("是结共体之数计线量部归算会得要价额账值重和长成管")


def is_han(ch: str) -> bool:
    """Return True if single character ch is a CJK Han ideograph."""
    if not ch:
        return False
    code = ord(ch)
    return (
        0x3400 <= code <= 0x4DBF
        or 0x4E00 <= code <= 0x9FFF
        or 0xF900 <= code <= 0xFAFF
        or 0x20000 <= code <= 0x2EBEF
    )


def has_han(text: str) -> bool:
    """Return True if text contains at least one CJK Han ideograph."""
    return any(is_han(ch) for ch in text)


def _is_punct(ch: str) -> bool:
    return unicodedata.category(ch).startswith("P")


def _is_space(ch: str) -> bool:
    return ch.isspace()


def zh_word_shaped(value: str) -> bool:
    """Return True if value looks like an ordinary Chinese word rather than a name."""
    if len(value) < 2:
        return False
    colour = True
    for ch in value:
        if not is_han(ch):
            return False
        colour = colour and (ch in ZH_COLOURS)
    if colour or value[-1] == "色":
        return True
    two = value[:2]
    if len(value) == 2:
        return two in ZH_WORDS or two in ZH_DICT
    if len(value) == 3:
        return (two in ZH_WORDS or two in ZH_DICT) and (value[2] in ZH_NOUN_ENDS)
    return False


def is_common_zh_word(value: str) -> bool:
    """Return True if value is in zhWords/zhDict or matches common Chinese word shape."""
    if not value:
        return False
    if value in ZH_WORDS or value in ZH_DICT:
        return True
    return zh_word_shaped(value)


def ends_any(s: str, words: Sequence[str], role: bool) -> bool:
    if role:
        s = s.rstrip(" \t")
        for sep in ("：", ":", "是", "为"):
            if s.endswith(sep):
                s = s[: -len(sep)].rstrip(" \t")
                break
    return any(s.endswith(w) for w in words)


def starts_any(s: str, words: Sequence[str]) -> bool:
    return any(s.startswith(w) for w in words)


def zh_word_not_name(s: str, a: int, b: int) -> bool:
    """Return True if s[a:b] is an ordinary Chinese word (unless role/title says person)."""
    return (
        zh_word_shaped(s[a:b])
        and not ends_any(s[:a], ZH_ROLES, True)
        and not starts_any(s[b:], ZH_TITLES)
    )


def zh_word(s: str) -> bool:
    """Return True if s starts with a 2-char word in ZH_WORDS."""
    return len(s) >= 2 and s[:2] in ZH_WORDS


def zh_nick(name: str) -> bool:
    """Return True if name is a nickname like 小王 / 老李 / 老张."""
    return len(name) == 2 and name[0] in ("小", "老") and name[1] in _IS_NICK


def zh_total(rest: str) -> bool:
    """Return True if 总 followed by rest is an ordinary word (总是, 总结, 总共)."""
    return bool(rest) and rest[0] in _TOTAL_SUFFIX_CHARS


def _ends_word(s: str) -> bool:
    return s == "" or not is_han(s[0])


def _sentence_start(s: str) -> bool:
    trimmed = s.rstrip(" \t\u3000")
    if not trimmed:
        return True
    last = trimmed[-1]
    return _is_punct(last) or _is_space(last)


def _word_after(s: str) -> bool:
    for w in ("说明", "说法", "讲解", "讲座", "讲义", "讲究"):
        if s.startswith(w):
            return not s.startswith("说明天")
    for v in ("发", "打"):
        if s.startswith(v):
            rest = s[len(v):]
            return bool(rest) and is_han(rest[0]) and rest[0] not in "了个给过一"
    return False


def _person_before(s: str) -> bool:
    if s and s[-1] in "我你您他她们":
        return True
    for n in (2, 3, 4):
        if n <= len(s):
            u = s[-n:]
            if u[0] in _MAY_START and has_han(u) and not zh_word(u):
                return True
    return False


def _joined(s: str, a: int, b: int, starts: set[int], ends: set[int]) -> bool:
    for j in _JOIN_TOKENS:
        if (s[b:].startswith(j) and (b + len(j)) in starts) or (
            s[:a].endswith(j) and (a - len(j)) in ends
        ):
            return True
    return False


def zh_trim(s: str, a: int, b: int) -> tuple[int, int]:
    """Trim trailing punctuation after Han chars and trailing titles from a PERSON span."""
    v = s[a:b]
    if not has_han(v):
        return a, b
    han = False
    for idx, ch in enumerate(v):
        if han and _is_punct(ch) and ch not in ("·", "・") and idx >= 2:
            v = v[:idx]
            break
        han = han or is_han(ch)
    for idx in range(len(v)):
        if idx >= 2 and starts_any(v[idx:], ZH_TITLES):
            v = v[:idx]
            break
    return a, a + len(v)


def _zh_name_at(s: str, i: int) -> tuple[int, int, bool]:
    rest = s[i:]
    if not rest or rest[0] not in _MAY_START:
        return 0, 0, False

    sur = 0
    for c in ZH_COMPOUND_SURNAMES:
        if rest.startswith(c):
            sur = len(c)
            break

    nick = False
    if sur == 0:
        ch = rest[0]
        if ch in ("小", "老") and len(rest) > 1 and rest[1] in _IS_NICK:
            sur = 2
            nick = True
        elif ch in _IS_SURNAME:
            sur = 1

    if sur == 0:
        return 0, 0, False

    ends: list[int] = []
    if nick:
        ends.append(i + sur)
    else:
        at = i + sur
        for _ in range(2):
            if at >= len(s):
                break
            ch = s[at]
            if not is_han(ch) or ch in _NOT_GIVEN:
                break
            at += 1
            ends.append(at)

    if not ends:
        return 0, 0, False

    if zh_word(rest):
        return 0, 0, False

    before = s[:i]
    role = ends_any(before, ZH_ROLES, True)
    verb = ends_any(before, ZH_BEFORE, False)
    for j in ("和", "与"):
        if verb and before.endswith(j):
            verb = _person_before(before[: -len(j)])
    if verb and before.endswith("一下"):
        verb = ends_any(before[:-2], ZH_ASK_VERBS, False)
    start = _sentence_start(before)

    # Nicknames like 小王 / 老张 after "的" (e.g. "华星的老张") are valid person cues.
    nick_possessive = nick and before.endswith("的")

    if not nick:
        after_sur = s[i + sur :]
        for title in (*ZH_TITLES, "总"):
            if after_sur.startswith(title) and not (title == "总" and zh_total(after_sur[len(title) :])):
                if role or verb or start or before.endswith("、") or before.endswith("和") or before.endswith("与"):
                    return i, i + sur + len(title), True
                # Still emit as an unconfirmed candidate if joined later.
                return i, i + sur + len(title), False

    if not role and not verb and not start and not nick_possessive:
        # Allow unconfirmed nickname candidates if joined by 和/与/跟/及/、 to a known person.
        if nick and (starts_any(s[ends[0] :], _JOIN_TOKENS) or ends_any(before, _JOIN_TOKENS, False)):
            return i, ends[0], False
        return 0, 0, False

    for e in reversed(ends):
        after = s[e:]
        if starts_any(after, ZH_AFTER) and not _word_after(after) and (role or verb or nick_possessive or not starts_any(after, ZH_ANY_AFTER)):
            return i, e, True
        if (role or verb or nick_possessive) and _ends_word(after):
            return i, e, True

    if role or nick_possessive:
        return i, ends[-1], True
    return i, ends[-1], False


def zh_name_spans(
    s: str,
    person_spans: Sequence[tuple[int, int]] = (),
    *,
    nicks_only: bool = False,
) -> list[tuple[int, int, str]]:
    """Find Chinese person names, nicknames (小王/老李), surname+title (孙经理/邓总), and joined names.

    Returns list of `(start, end, detector_tag)` in Python char offsets.
    """
    if not has_han(s):
        return []

    candidates: list[list[object]] = []  # [start, end, confirmed: bool, detector: str]
    i = 0
    while i < len(s):
        a, b, ok = _zh_name_at(s, i)
        if b == 0:
            i += 1
            continue
        i = b
        cand = s[a:b]
        is_nick_cand = zh_nick(cand)
        is_title_cand = (not is_nick_cand) and any(
            cand.endswith(t) and len(cand) > len(t) for t in (*ZH_TITLES, "总")
        )
        if nicks_only and not is_nick_cand and not is_title_cand:
            continue
        if zh_word_not_name(s, a, b):
            continue
        detector = "zhname_nick" if is_nick_cand else "zhname"
        candidates.append([a, b, ok, detector])

    starts: set[int] = {p[0] for p in person_spans}
    ends: set[int] = {p[1] for p in person_spans}
    for c in candidates:
        if c[2]:
            starts.add(int(c[0]))
            ends.add(int(c[1]))

    grew = True
    while grew:
        grew = False
        for c in candidates:
            if not c[2] and _joined(s, int(c[0]), int(c[1]), starts, ends):
                c[2] = True
                starts.add(int(c[0]))
                ends.add(int(c[1]))
                grew = True

    return [
        (int(c[0]), int(c[1]), str(c[3]))
        for c in candidates
        if c[2]
    ]
