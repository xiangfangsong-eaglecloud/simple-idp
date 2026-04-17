package main

import (
	"fmt"
	"html"
	"net/http"
	"simple-idp/internal/samlmock"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	confirmLoginParam = "confirm_login"
	confirmLoginFlag  = "1"
)

// 返回临时授权码 code
func sso(c *gin.Context) {
	if maybeRenderLoginPage(c, "OAuth2") {
		return
	}

	fixedCode := "1234567890"
	clientId := c.Query("client_id")
	responseType := c.Query("response_type")
	redirectUri := c.Query("redirect_uri")
	state := c.Query("state")
	fmt.Printf("clientId: %s, responseType: %s, redirectUri: %s, state: %s", clientId, responseType, redirectUri, state)

	var redirectUrl string
	if strings.Contains(redirectUri, "?") {
		redirectUrl = redirectUri + "&code=" + fixedCode
	} else {
		redirectUrl = redirectUri + "?code=" + fixedCode
	}
	redirectUrl += "&state=" + state + "&session_state=39t-d923r-d923rnf-39"
	c.Redirect(http.StatusFound, redirectUrl)
}

func token(c *gin.Context) {
	clientId := c.Query("client_id")
	clientSecret := c.Query("client_secret")
	code := c.Query("code")
	redirectUri := c.Query("redirect_uri")
	fmt.Printf("clientId: %s, clientSecret: %s, code: %s, redirectUri: %s", clientId, clientSecret, code, redirectUri)
	c.JSON(http.StatusOK, gin.H{
		"access_token":  "skiew234i3i4o6uy77b4k3b3v2j1vv53j",
		"uid":           "admin",
		"expires_in":    3600,
		"refresh_token": "ed3d93234i3i4o6ue8ws9qrfd6se94df3",
		"a": gin.H{
			"b": "c",
			"c": "d",
		},
		"list": []gin.H{
			{"id": 1, "name": "name1", "value": "v1"},
			{"id": 2, "name": "name2", "value": "v2"},
			{"id": 3, "name": "name3", "value": "v3"},
			{"id": 4, "name": "name4", "value": "v4"},
			{"id": 5, "name": "name5", "value": "v5"},
		},
	})
}

// CAS 获取 ticket
func casLogin(c *gin.Context) {
	if maybeRenderLoginPage(c, "CAS") {
		return
	}

	service := c.Query("service")
	fmt.Printf("service: %s", service)
	redirectUrl := service
	if strings.Contains(service, "?") {
		redirectUrl = service + "&ticket=1234567890"
	} else {
		redirectUrl = service + "?ticket=1234567890"
	}
	c.Redirect(http.StatusFound, redirectUrl)
}

func buildRouter(cfg appConfig) (*gin.Engine, error) {
	r := gin.Default()

	oauth2 := r.Group("/oauth2")
	{
		oauth2.GET("/sso", sso)
		oauth2.POST("/token", token)
	}

	cas := r.Group("/cas")
	{
		cas.GET("/login", casLogin)
	}

	samlService, err := samlmock.NewService(samlmock.Config{
		EntityID:        cfg.samlEntityID(),
		SSOURL:          cfg.samlSSOURL(),
		CertificatePath: "testdata/saml/idp.crt",
		PrivateKeyPath:  "testdata/saml/idp.key",
	})
	if err != nil {
		return nil, err
	}

	saml := r.Group("/saml")
	{
		saml.GET("/metadata", gin.WrapF(samlService.MetadataHandler))
		saml.GET("/sso", func(c *gin.Context) {
			if maybeRenderLoginPage(c, "SAML") {
				return
			}
			samlService.SSOHandler(c.Writer, c.Request)
		})
	}

	return r, nil
}

func maybeRenderLoginPage(c *gin.Context, protocol string) bool {
	if c.Query(confirmLoginParam) == confirmLoginFlag {
		return false
	}

	renderLoginPage(c, protocol)
	return true
}

func renderLoginPage(c *gin.Context, protocol string) {
	var hiddenInputs strings.Builder

	for key, values := range c.Request.URL.Query() {
		if key == confirmLoginParam {
			continue
		}

		for _, value := range values {
			hiddenInputs.WriteString(fmt.Sprintf(
				`<input type="hidden" name="%s" value="%s">`,
				html.EscapeString(key),
				html.EscapeString(value),
			))
		}
	}

	hiddenInputs.WriteString(fmt.Sprintf(
		`<input type="hidden" name="%s" value="%s">`,
		confirmLoginParam,
		confirmLoginFlag,
	))

	page := fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>模拟登录</title>
	<style>
		body {
			margin: 0;
			min-height: 100vh;
			display: flex;
			align-items: center;
			justify-content: center;
			background: linear-gradient(135deg, #f2f6ff 0%%, #fdf7ef 100%%);
			font-family: "Microsoft YaHei", sans-serif;
		}
		.card {
			width: min(420px, calc(100%% - 32px));
			padding: 32px;
			border-radius: 16px;
			background: #ffffff;
			box-shadow: 0 18px 45px rgba(15, 23, 42, 0.12);
			text-align: center;
		}
		h1 {
			margin: 0 0 12px;
			font-size: 28px;
		}
		p {
			margin: 0 0 24px;
			color: #334155;
			font-size: 16px;
		}
		button {
			width: 100%%;
			border: none;
			border-radius: 999px;
			padding: 14px 18px;
			font-size: 16px;
			font-weight: 600;
			color: #ffffff;
			background: #1453b8;
			cursor: pointer;
		}
		button:hover {
			background: #0f438f;
		}
	</style>
</head>
<body>
	<div class="card">
		<h1>模拟登录</h1>
		<p>当前认证协议：%s</p>
		<form method="get" action="%s">
			%s
			<button type="submit">登录</button>
		</form>
	</div>
</body>
</html>`,
		html.EscapeString(protocol),
		html.EscapeString(c.Request.URL.Path),
		hiddenInputs.String(),
	)

	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(page))
}

func main() {
	cfg, err := loadConfig(defaultConfigPath)
	if err != nil {
		panic(err)
	}

	r, err := buildRouter(cfg)
	if err != nil {
		panic(err)
	}
	err = r.Run(":8080")
	if err != nil {
		return
	}
}
