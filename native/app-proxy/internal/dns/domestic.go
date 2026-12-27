package dns

import (
	"os"
	"strings"
)

// DefaultDomesticSuffixes keeps unselected domestic Windows apps on optimal domestic CDNs in "smart" DNS mode.
var DefaultDomesticSuffixes = []string{
	"cn",
	"qq.com",
	"wechat.com",
	"weixin.com",
	"tenpay.com",
	"qpic.cn",
	"qlogo.cn",
	"gtimg.com",
	"myqcloud.com",
	"baidu.com",
	"bdimg.com",
	"bdstatic.com",
	"bcebos.com",
	"taobao.com",
	"tmall.com",
	"alibaba.com",
	"alicdn.com",
	"aliyun.com",
	"aliyuncs.com",
	"alipay.com",
	"alipayobjects.com",
	"mmstat.com",
	"jd.com",
	"360buyimg.com",
	"jcloudcs.com",
	"bilibili.com",
	"bilivideo.com",
	"bilivideo.cn",
	"hdslb.com",
	"biliapi.net",
	"zhihu.com",
	"zhimg.com",
	"douyin.com",
	"douyincdn.com",
	"douyinpic.com",
	"douyinvod.com",
	"bytedance.com",
	"byteimg.com",
	"toutiao.com",
	"snssdk.com",
	"pstatp.com",
	"163.com",
	"126.com",
	"126.net",
	"netease.com",
	"music.126.net",
	"sina.com",
	"weibo.com",
	"weibocdn.com",
	"mi.com",
	"xiaomi.com",
	"miui.com",
	"huawei.com",
	"hicloud.com",
	"meituan.com",
	"meituan.net",
	"dianping.com",
	"pinduoduo.com",
	"yangkeduo.com",
	"ctrip.com",
	"amap.com",
	"autonavi.com",
	"dingtalk.com",
	"wps.com",
	"csdn.net",
	"gitee.com",
	"douban.com",
	"doubanio.com",
	"iqiyi.com",
	"youku.com",
	"sohu.com",
	"360.cn",
	"360safe.com",
	"kugou.com",
	"kuwo.cn",
	"xunlei.com",
	"sandai.net",
	"steamcontent.com",
	"steamserver.net",
	"doh.pub",
	"alidns.com",
	"dnspod.cn",
}

// DefaultLocalExclusions mirrors Proxifier's local/intranet DNS exclusion list.
var DefaultLocalExclusions = []string{
	"localhost",
	"*.local",
	"*.lan",
	"*.internal",
	"*.home.arpa",
	"*.localdomain",
	"*.in-addr.arpa",
	"*.ip6.arpa",
}

// Policy evaluates whether a queried domain should bypass DNS proxying.
type Policy struct {
	exclusions       []string
	domesticSuffixes map[string]struct{}
	hostName         string
}

// NewPolicy compiles local exclusion patterns and domestic suffixes.
func NewPolicy(customExclusions, customDomestic []string) *Policy {
	host, _ := os.Hostname()
	host = strings.ToLower(strings.TrimSpace(host))

	excls := make([]string, 0, len(DefaultLocalExclusions)+len(customExclusions)+1)
	excls = append(excls, DefaultLocalExclusions...)
	if host != "" {
		excls = append(excls, host)
	}
	for _, e := range customExclusions {
		s := strings.ToLower(strings.TrimSpace(e))
		if s == "" {
			continue
		}
		if s == "%computername%" {
			if host != "" {
				excls = append(excls, host)
			}
			continue
		}
		excls = append(excls, strings.TrimSuffix(s, "."))
	}

	dom := make(map[string]struct{}, len(DefaultDomesticSuffixes)+len(customDomestic))
	for _, s := range DefaultDomesticSuffixes {
		dom[strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "."))] = struct{}{}
	}
	for _, s := range customDomestic {
		v := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(s), "."), "*."))
		if v != "" {
			dom[v] = struct{}{}
		}
	}
	return &Policy{
		exclusions:       excls,
		domesticSuffixes: dom,
		hostName:         host,
	}
}

// IsLocalExcluded returns true for localhost, single-label intranet names, reverse PTR, and exclusion matches.
func (p *Policy) IsLocalExcluded(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return true
	}
	// Single-label hostnames (e.g. intranet machine names) stay local.
	if !strings.Contains(d, ".") {
		return true
	}
	for _, pat := range p.exclusions {
		if matchDomainPattern(pat, d) {
			return true
		}
	}
	return false
}

// IsDomestic reports whether domain matches a domestic direct suffix (used in smart mode for Dnscache).
func (p *Policy) IsDomestic(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	for {
		if _, ok := p.domesticSuffixes[d]; ok {
			return true
		}
		dot := strings.IndexByte(d, '.')
		if dot < 0 {
			return false
		}
		d = d[dot+1:]
	}
}

func matchDomainPattern(pat, domain string) bool {
	if pat == domain {
		return true
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := pat[1:] // ".local"
		return strings.HasSuffix(domain, suffix) || domain == pat[2:]
	}
	return false
}
