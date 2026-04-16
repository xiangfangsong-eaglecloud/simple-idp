package main

import (
	"fmt"
	"github.com/gin-gonic/gin"
	"net/http"
	"simple-idp/internal/samlmock"
	"strings"
)

// 返回临时授权码code
func sso(c *gin.Context) {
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

// CAS获取ticket
func casLogin(c *gin.Context) {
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

func buildRouter() (*gin.Engine, error) {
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
		EntityID:        "http://localhost:8080/saml/metadata",
		SSOURL:          "http://localhost:8080/saml/sso",
		CertificatePath: "testdata/saml/idp.crt",
		PrivateKeyPath:  "testdata/saml/idp.key",
	})
	if err != nil {
		return nil, err
	}

	saml := r.Group("/saml")
	{
		saml.GET("/metadata", gin.WrapF(samlService.MetadataHandler))
		saml.GET("/sso", gin.WrapF(samlService.SSOHandler))
	}

	return r, nil
}

func main() {
	r, err := buildRouter()
	if err != nil {
		panic(err)
	}
	err = r.Run(":8080")
	if err != nil {
		return
	}
}
