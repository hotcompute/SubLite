const args = process.argv.slice(2).map(Number)
const [devices=10,minutes=360,links=1,admin=30,other=0]=args
if(args.length>5 || !args.every(Number.isSafeInteger) || args.some(n=>n<0) || !minutes || !links) throw Error('参数依次为设备数、间隔分钟、每设备链接数、管理请求、其他请求。间隔和链接数必须为正整数。')
const pulls = devices * links * Math.ceil(1440/minutes)
const total = pulls + admin + 24 + other
console.table({'每日订阅请求':pulls,'每日请求预算合计':total,'免费额度占比':(total/1000).toFixed(3)+'%','剩余请求（负数代表超额）':100000-total,'订阅读取和定时检查的工作区查询次数':pulls+24})
