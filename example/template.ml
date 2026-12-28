let page s b =
  Printf.sprintf {|
  <!DOCTYPE html>
  <html>
    <head>
      <title>WebAuthn Demo</title>
      <script>
      function bufferEncode(value) {
        return value.toBase64({alphabet: "base64url"});
      }
      function bufferDecode(value) {
        return Uint8Array.fromBase64(value, {alphabet: "base64url"});
      }
      </script>
      <script>%s</script>
     </head><body>%s</body></html>|} s b

let overview notes authenticated_as users =
  let authenticated_as =
    match authenticated_as with
    | None ->
      "<h2>Not authenticated</h2>
      <form action='/authenticate' method='post' enctype='multipart/form-data'>\
      <input name='username' /><button type='submit'>authenticate</button></form>"
    | Some user -> Printf.sprintf {|<h2>Authenticated as %s</h2>
<form action="/logout" method="post"><input type="submit" value="Log out"/></form>
|} user
  and links =
    {|<h2>Register</h2><ul>
<li><a href="/register">register</a></li>
</ul>
|}
  and users =
    String.concat ""
      ("<h2>Users</h2>
      <p>For demonstration purposes the usernames and credential IDs are displayed below.
      Don't do this in production.</p><ul>" ::
       List.map (fun (username, credentials) ->
           let credentials =
             List.map (Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet) credentials
           in
           let credentials =
             "<ul>" ::
             List.map (Printf.sprintf "<li>%s</li>") credentials
             @ [ "</ul>" ]
             |> String.concat ""
           in
           Printf.sprintf
             {|<li><form action="/authenticate" method="post" enctype="multipart/form-data"><input name="username" type="hidden" value=%S/>%S <button type="submit">authenticate</button></form>%s</li>|}
             username username credentials)
         users
       @ [ "</ul>" ])
  in
  page "" (String.concat "" (notes @ [authenticated_as;links;users]))

let register_view rpid user =
  let script = Printf.sprintf {|
  function makePublicKey(challengeData, attestation) {
    let challenge = bufferDecode(challengeData.challenge);
    let user_id = bufferDecode(challengeData.user.id);
    return {
      challenge: challenge,
      rp: {
        id: "%s",
        name: "WebAuthn Demo from robur.coop"
      },
      user: {
        id: user_id,
        displayName: challengeData.user.displayName,
        name: challengeData.user.name
      },
      pubKeyCredParams: [
        {
          type: "public-key",
          alg: -7
        }
      ],
      attestation: attestation,
      excludeCredentials: challengeData.excludeCredentials.map(id => ({ type: "public-key",
        id: bufferDecode(id)}))
    };
  }
  function do_register(username, attestation) {
    let headers = new Headers();
    headers.append("Content-Type", "application/json");
    fetch("/registration-challenge/", { method: "POST", body: JSON.stringify({ username: username }), headers: headers })
      .then(response => response.json())
      .then(function (challengeData) {
        if ("error" in challengeData) {
          return alert(challengeData.error);
        }
        let publicKey = makePublicKey(challengeData, attestation);
        navigator.credentials.create({ publicKey })
          .then(function (credential) {
            let response = credential.response;
            let attestationObject = new Uint8Array(response.attestationObject);
            let clientDataJSON = new Uint8Array(response.clientDataJSON);

            let body =
              JSON.stringify({
                userID: challengeData.user.id,
                attestationObject: bufferEncode(attestationObject),
                clientDataJSON: bufferEncode(clientDataJSON),
              });

            let headers = {'Content-type': "application/json; charset=utf-8"};

            let request = new Request('/registration-finish/', { method: 'POST', body: body, headers: headers } );
            fetch(request)
            .then(function (response) {
              if (!response.ok && response.status != 403) {
                alert("bad response: " + response.status);
                return
              };
              response.json().then(function (success) {
                alert(success ? "Successfully registered!" : "Failed to register :(");
                window.location = "/";
              });
            });
          }).catch(function (err) {
            // XXX: only if the exception came from navigator.credentials.create()
            if (err.name === "InvalidStateError") {
              alert("authenticator already registered");
            } else {
              alert("exception: " + err);
            }
            window.location = "/";
          });
      });
  }
  function doit() {
    let username = document.getElementById("username").value;
    let attestation = document.getElementById("attestation").value;
    return do_register(username, attestation);
  }
|} rpid
  and body =
    Printf.sprintf {|
      <p>Welcome.</p>
      <form method="post" id="form" onsubmit="return false;">
        <label for="username" >Desired username</label><input name="username" id="username" value="%s"/>
        <label for="attestation">Attestation type</label><select name="attestation" id="attestation">
          <option value="direct">direct</option>
          <option value="indirect">indirect</option>
          <option value="none">none</option>
        </select>
        <button id="button" type="button" onmousedown="doit()">Register</button>
      </form>
|} user
  in
  page script body

let authenticate_view challenge credentials user =
  let script =
    Printf.sprintf {|
    let request_options = {
        challenge: bufferDecode("%s"),
        allowCredentials: %s.map(x => { x.id = bufferDecode(x.id); return x }),
    };
    navigator.credentials.get({ publicKey: request_options })
      .then(function (assertion) {
        let response = assertion.response;
        let authenticatorData = new Uint8Array(assertion.response.authenticatorData);
        let clientDataJSON = new Uint8Array(assertion.response.clientDataJSON);
        let signature = new Uint8Array(assertion.response.signature);
        let userHandle = assertion.response.userHandle ? new Uint8Array(assertion.response.userHandle) : null;

        let username = %S
        let body =
          JSON.stringify({
            assertion: assertion.toJSON(),
            username: username
          });

        let headers = {'Content-type': "application/json; charset=utf-8"};
        let request = new Request('/authenticate-finish/', { method: 'POST', body: body, headers: headers } );
        fetch(request)
        .then(function (response) {
          if (response.status === 403) {
            alert("Failed to authenticate :(");
            window.location = "/";
            return
          }
          if (!response.ok) {
            alert("bad response: " + response.status);
            window.location = "/";
            return
          };
          // TODO: Display warning from json
          alert("Successfully authenticated!");
          window.location = "/";
        });
      }).catch(function (err) {
        /* TODO: more complete error handling */
        if (err instanceof DOMException && err.name === "NotAllowedError") {
          alert("try again later");
          window.location = "/";
        } else {
          alert("exception: " + err);
          window.location = "/";
        }
      });
    |} challenge
       (Yojson.to_string (`List
         (List.map (fun credential_id ->
            (`Assoc ["id", `String credential_id; "type", `String "public-key"]))
          credentials)))
       user
  and body =
    Printf.sprintf {|
      <p>Touch your token to authenticate as %S.</p>
|} user
  in
  page script body
