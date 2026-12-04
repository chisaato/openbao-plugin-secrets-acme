package acme

import (
	"context"
	"fmt"
	"strings"

	"github.com/chisaato/openbao-plugin-secrets-acme/pkg/storage"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const storageKeyRoles = storage.StorageKeyRoles

// roleEntry 兼容 storage.RoleEntry
type roleEntry = storage.RoleEntry

// validateNames：通配符剥 "*." 后按 bare/sub 语义校验（含 PKI 语义一致性）。
// "*.allowed 域" 视为对白名单域的通配引用直接放行；其余与裸域/子域规则一致。
// 若 role.AllowAnyName 为 true，则跳过白名单及裸域/子域限制。
func validateNames(cn string, alt []string, role *roleEntry) error {
	for _, name := range append([]string{cn}, alt...) {
		if name == "" {
			return fmt.Errorf("域名为空")
		}
		if role.AllowAnyName {
			continue
		}
		wildcard := strings.HasPrefix(name, "*.")
		bare := strings.TrimPrefix(name, "*.")
		matched := false
		for _, allowed := range role.AllowedDomains {
			if bare == allowed {
				if wildcard {
					// 通配符按 bare 计：*.example.com 覆盖 example.com 白名单域。
					matched = true
					break
				}
				if !role.AllowBareDomains {
					return fmt.Errorf("域名 %q 是裸域，需要 allow_bare_domains", name)
				}
				matched = true
				break
			}
			if strings.HasSuffix(bare, "."+allowed) {
				if !role.AllowSubdomains {
					return fmt.Errorf("域名 %q 是子域，需要 allow_subdomains", name)
				}
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("域名 %q 不在 allowed_domains 内", name)
		}
	}
	return nil
}

func (b *backend) getRole(ctx context.Context, s logical.Storage, name string) (*roleEntry, error) {
	return storage.GetRole(ctx, s, name)
}

func pathRoles(b *backend) []*framework.Path {
	fields := map[string]*framework.FieldSchema{
		"name":               {Type: framework.TypeString, Description: "role 名（certs/{role} 引用）。"},
		"account":            {Type: framework.TypeString, Required: true, Description: "accounts/{name}。"},
		"allowed_domains":    {Type: framework.TypeCommaStringSlice, Description: "允许的域名（逗号分隔）。"},
		"allow_bare_domains": {Type: framework.TypeBool, Description: "允许裸域。"},
		"allow_subdomains":   {Type: framework.TypeBool, Description: "允许子域。"},
		"allow_any_name":     {Type: framework.TypeBool, Description: "允许任意域名签发（跳过 allowed_domains 校验）。"},
		"disable_cache":      {Type: framework.TypeBool, Description: "禁用证书缓存（每次真签发）。"},
		"disable_cert_reuse": {Type: framework.TypeBool, Description: "禁用 account 级证书覆盖复用（泛域名服务单域请求）。"},
		"cache_for_ratio":    {Type: framework.TypeInt, Default: 70, Description: "剩余寿命低于总寿命该百分比时重签；(0,100]。"},
		"output_kv_mount":    {Type: framework.TypeString, Description: "证书同步输出到该 KV mount（certs/{cert_id}）；空=不输出。"},
		"key_type":           {Type: framework.TypeString, Default: certKeyTypeDefault, Description: "证书密钥类型：" + certKeyTypesHelp + "。默认 EC256（ECC P-256）：当前公认安全基线，签发/握手最快、体积最小；P-384 仅在需要更长安全余量或合规要求时选；RSA-3072 强度与 P-256 相当但开销更高，仅在客户端必须 RSA 时选。区别于 account.key_type（账号身份密钥，创建后不可改）。"},
		"preferred_chain":    {Type: framework.TypeString, Description: `默认偏好证书链（RFC 8555 alternate chain，按 issuer CN 子串匹配，如 "ISRG Root X1"）；certs 请求可用 preferred_chain 单次覆盖。空=CA 默认链。变更只影响之后的新签发，既有缓存条目不变（需 force=true 立即重签）。`},
	}
	entry := &framework.Path{
		Pattern: "roles/" + framework.GenericNameRegex("name"),
		Fields:  fields,
		ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
			r, err := b.getRole(ctx, req.Storage, d.Get("name").(string))
			return r != nil, err
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathRoleWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathRoleWrite},
			logical.ReadOperation: &framework.PathOperation{
				Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
					role, err := b.getRole(ctx, req.Storage, d.Get("name").(string))
					if err != nil || role == nil {
						return nil, err
					}
					return &logical.Response{Data: map[string]interface{}{
						"account":            role.Account,
						"allowed_domains":    role.AllowedDomains,
						"allow_bare_domains": role.AllowBareDomains,
						"allow_subdomains":   role.AllowSubdomains,
						"allow_any_name":     role.AllowAnyName,
						"disable_cache":      role.DisableCache,
						"disable_cert_reuse": role.DisableCertReuse,
						"cache_for_ratio":    role.CacheForRatio,
						"output_kv_mount":    role.OutputKVMount,
						// key_type 回显生效值：旧 role 条目零值空串按默认 EC256 展示。
						"key_type":        string(resolveCertKeyType(role)),
						"preferred_chain": role.PreferredChain,
					}}, nil
				},
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
					return nil, req.Storage.Delete(ctx, storageKeyRoles+d.Get("name").(string))
				},
			},
		},
	}
	list := &framework.Path{
		Pattern: "roles/?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{
				Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
					keys, err := req.Storage.List(ctx, storageKeyRoles)
					if err != nil {
						return nil, err
					}
					return logical.ListResponse(keys), nil
				},
			},
		},
	}
	rename := &framework.Path{
		Pattern: "roles/" + framework.GenericNameRegex("name") + "/rename",
		Fields: map[string]*framework.FieldSchema{
			"name":     {Type: framework.TypeString},
			"new_name": {Type: framework.TypeString, Required: true, Description: "新 role 名。"},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathRoleRename},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathRoleRename},
		},
	}
	return []*framework.Path{entry, list, rename}
}

func (b *backend) pathRoleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	existing, err := b.getRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	role := &roleEntry{CacheForRatio: 70, KeyType: certKeyTypeDefault}
	if existing != nil {
		role = existing
	}

	acc, ok := d.GetOk("account")
	if !ok {
		if existing == nil {
			return logical.ErrorResponse("account 必填"), nil
		}
	} else {
		role.Account = acc.(string)
	}
	account, err := b.getAccount(ctx, req.Storage, role.Account)
	if err != nil {
		return nil, err
	}
	if account == nil {
		return logical.ErrorResponse("account %q 不存在", role.Account), nil
	}

	if ad, ok := d.GetOk("allowed_domains"); ok {
		role.AllowedDomains = ad.([]string)
	}
	if v, ok := d.GetOk("allow_any_name"); ok {
		role.AllowAnyName = v.(bool)
	}
	if !role.AllowAnyName && len(role.AllowedDomains) == 0 {
		return logical.ErrorResponse("allow_any_name 为 false 时 allowed_domains 必填"), nil
	}
	// bool 字段仅在请求中显式出现时覆盖（GetOk 对显式 false 也返回 ok=true，
	// 允许显式改回 false）；未提及则保留旧值，避免部分更新静默重置。
	// 与 path_accounts.go 的 account bool 字段处理一致。
	if v, ok := d.GetOk("allow_bare_domains"); ok {
		role.AllowBareDomains = v.(bool)
	}
	if v, ok := d.GetOk("allow_subdomains"); ok {
		role.AllowSubdomains = v.(bool)
	}
	if v, ok := d.GetOk("disable_cache"); ok {
		role.DisableCache = v.(bool)
	}
	if v, ok := d.GetOk("disable_cert_reuse"); ok {
		role.DisableCertReuse = v.(bool)
	}
	// cache_for_ratio 有 Default=70：未显式携带键时 GetOk ok=false，跳过以保留
	// 旧值；显式携带时校验 (0,100]（Default 70 非零，显式传值恒可读到）。
	if ratio, ok := d.GetOk("cache_for_ratio"); ok {
		v := ratio.(int)
		if v <= 0 || v > 100 {
			return logical.ErrorResponse("cache_for_ratio 必须在 (0,100] 内"), nil
		}
		role.CacheForRatio = v
	}
	if o, ok := d.GetOk("output_kv_mount"); ok {
		role.OutputKVMount = o.(string)
	}
	// key_type：显式携带时校验证书密钥白名单（区别于 account.key_type 的账号
	// 身份密钥白名单）。空串无法经 GetOk 读到（与 output_kv_mount 同一局限），
	// 默认值 EC256 时创建即落存储显式值。
	if v, ok := d.GetOk("key_type"); ok {
		typed := v.(string)
		if _, valid := certKeyTypes[typed]; !valid {
			return logical.ErrorResponse("key_type 必须是 %s（证书公钥类型；账号身份密钥类型请配置 account 的 key_type）", certKeyTypesHelp), nil
		}
		role.KeyType = typed
	}
	if v, ok := d.GetOk("preferred_chain"); ok {
		role.PreferredChain = v.(string)
	}

	item, err := logical.StorageEntryJSON(storageKeyRoles+name, role)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, item); err != nil {
		return nil, err
	}
	return nil, nil
}
