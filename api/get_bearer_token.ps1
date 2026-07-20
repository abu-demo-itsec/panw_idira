$IDIRA_Identity_tenant_ID = "" #ex: ABC1234
$IDIRA_tenant_app_ID = "" #OAuth2 authorization endpoint ID
$IDIRA_tenant_client_ID = "" #Service acccount username
$IDIRA_tenant_client_secret = "" #Service acccount password
$IDIRA_tenant_URL = "https://$($CyberArk_Identity_tenant_ID).id.cyberark.cloud/"

function Get-Bearer_Token {

    $Request = @{
        Uri         = "$($IDIRA_tenant_URL)/oauth2/token/$($IDIRA_tenant_app_ID)"
        Method      = "POST"
        ContentType = 'application/x-www-form-urlencoded'
        Headers = @{'accept' = '*/*'}
        Body        = @{
            grant_type    = "client_credentials"
            client_id     = "$($IDIRA_tenant_client_ID)"
            client_secret = "$($IDIRA_tenant_client_secret)"
            scope = "all"
        }
    }

    Invoke-RestMethod @Request
}
$Access_Token = Get-Bearer_Token
$Access_Token.access_token