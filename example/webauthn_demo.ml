module Sql = Sql

type credential = (Mirage_crypto_ec.P256.Dsa.pub * string * X509.Certificate.t option)

type env =
  { pk : Jws.Pk.t
  ; webauthn : Webauthn.t
  ; database_uri : string
  ; sw : Caqti_miou.Switch.t
  ; challenge_lifetime : int }

let dec_b64string_result =
  let dec s = Base64.(decode ~pad:false ~alphabet:uri_safe_alphabet) s in
  Jsont.(map ~dec string)

let enc_b64string =
  let enc = Base64.(encode_string ~alphabet:uri_safe_alphabet) in
  Jsont.(map ~enc string)

let authenticated_as =
  Vif.Middlewares.v ~name:"authenticated_as" @@ fun req _string server { pk; _ } ->
  let ( let* ) = Option.bind in
  let* str = Vif.Cookie.get ~name:"authenticated_as" server req |> Result.to_option in
  Logs.info (fun m -> m "Has 'authenticated_as' cookie: %S" str);
  let* jwt =
    let r = Jwt.decode ~public:(Jws.Pk.public pk) str in
    Logs.info (fun m -> Result.iter_error (fun (`Msg msg) -> m "Jwt decode error: %s" msg) r);
    r
    |> Result.to_option in
  let userid = Jwt.value jwt ~key:"user_uid" dec_b64string_result in
  Option.bind userid Result.to_option

(* The type of errors that functions interacting with the database might
   return. This is needed due to Vif devices being invariant (I think). *)
type error =
  [ Caqti.Error.load_or_connect
  | Caqti.Error.call_or_retrieve
  | `In_progress
  | `Unsuccesful of Webauthn.error
  | `Unknown_challenge
  | `Invalid_username ]

let pp_error ppf = function
  | #Caqti.Error.t as e -> Caqti.Error.pp ppf e
  | `In_progress -> Fmt.pf ppf "registration already in progress"
  | `Unsuccesful e -> Fmt.pf ppf "unsuccessful: %a" Webauthn.pp_error e
  | `Unknown_challenge -> Fmt.pf ppf "unknown challenge"
  | `Invalid_username -> Fmt.pf ppf "username is not valid"

let sqlite3 : (_, (_, error) Caqti_miou_unix.Pool.t) Vif.Device.device =
  let finally = Caqti_miou_unix.Pool.drain in
  Vif.Device.v ~name:"database" ~finally []
  @@ fun (_server, { sw; database_uri; _ }) ->
  let uri = Uri.of_string database_uri in
  let ( let$ ) x f = match x with
    | Error err ->
      Logs.err (fun m -> m "%a" pp_error err);
      Fmt.failwith "%a" pp_error err
    | Ok x -> f x
  in
  let$ pool = Caqti_miou_unix.connect_pool ~sw uri in
  let fn (module Db : Caqti_miou.CONNECTION) =
    let open Result.Syntax in
    let* () = Db.exec Sql.User.migrate () in
    let* () = Db.exec Sql.Credential.migrate () in
    let* () = Db.exec Sql.Registration_challenge.migrate () in
    Db.exec Sql.Authentication_challenge.migrate ()
  in
  let$ () = Caqti_miou_unix.Pool.use fn pool in
  pool

let now () =
  let now = Unix.gettimeofday () in
  Float.to_int now

let expiry_job : (_, unit Miou.t) Vif.Device.device =
  let rec job challenge_lifetime pool =
    let expire_since = now () - challenge_lifetime in
    let fn (module Db : Caqti_miou.CONNECTION) =
      let open Result.Syntax in
      let* () = Db.exec Sql.Authentication_challenge.expire expire_since in
      Db.exec Sql.Registration_challenge.expire expire_since
    in
    let () =
      match Caqti_miou_unix.Pool.use fn pool with
      | Error e -> Logs.warn (fun m -> m "expiry_job: %a" pp_error e)
      | Ok () -> ()
    in
    Miou_unix.sleep 300.;
    job challenge_lifetime pool
  in
  let finally = Miou.cancel in
  Vif.Device.v ~name:"expiry-job" ~finally [ Vif.Device.value sqlite3 ]
  @@ fun pool (_server, env) ->
  Miou.async @@ fun () ->
  job env.challenge_lifetime pool

type form =
  { username : string
  ; attestation : [ `Direct | `Indirect | `None ] }

let form =
  let open Vif.Multipart_form in
  let attestation =
    conv string @@ function
    | "direct" -> `Direct
    | "indirect" -> `Indirect
    | _ -> `None in
  record (fun username attestation -> { username; attestation })
  |+ field "username" string
  |+ field "attestation" attestation
  |> sealr

let b64_dec s = Base64.(decode_exn ~alphabet:uri_safe_alphabet) s
and b64_enc s = Base64.(encode_string ~alphabet:uri_safe_alphabet) s

let error_jsont =
  let open Jsont in
  Object.enc_only ~kind:"Error" ()
  |> Object.mem "error" string ~enc:Fun.id
  |> Object.finish

let auth_jsont =
  let open Jsont in
  Object.enc_only ~kind:"Warning" ()
  |> Object.mem "warning" (option string) ~enc:Fun.id ~enc_omit:Option.is_none
  |> Object.finish

let registration_challenge_jsont =
  let open Jsont in
  let b64 = map string ~dec:b64_dec ~enc:b64_enc in
  let user =
    let id (~userid, ~username:_) = b64_enc userid
    and username (~userid:_, ~username) = username in
    Object.enc_only ()
    |> Object.mem "id" string ~enc:id
    |> Object.mem "name" string ~enc:username
    |> Object.mem "displayName" string ~enc:username
    |> Object.finish in
  Object.enc_only ()
  |> Object.mem "challenge" string ~enc:(fun (~challenge, ~user:_, ~excludeCredentials:_) -> challenge)
  |> Object.mem "user" user ~enc:(fun (~challenge:_, ~user, ~excludeCredentials:_) -> user)
  |> Object.mem "excludeCredentials" (list b64) ~enc:(fun (~challenge:_, ~user:_, ~excludeCredentials) -> excludeCredentials)
  |> Object.finish

let rec gen ((module Db : Caqti_miou.CONNECTION) as db) =
  let user_uid = Mirage_crypto_rng.generate 16 in
  let open Result.Syntax in
  let* r = Db.find_opt Sql.User.get_by_uid user_uid in
  if Option.is_some r
  then gen db else Ok user_uid

let main req server _env =
  let authenticated_as = Vif.Request.get authenticated_as req in
  Logs.debug (fun m -> m "authenticated_as %a" Fmt.Dump.(option string) authenticated_as);
  let flash = [] in
  let fn (module Db : Caqti_miou.CONNECTION) =
    let open Result.Syntax in
    let* users = Db.collect_list Sql.User.user_listing () in
    let* users =
      List.fold_left (fun acc (id, _user_uid, username) ->
          let* acc in
          let* credentials = Db.collect_list Sql.Credential.credential_ids_for_user id in
          Ok ((username, credentials) :: acc))
        (Ok [])
        users
    in
    let* r  =
      match authenticated_as with
      | None -> Ok None
      | Some uid ->
        Db.find_opt Sql.User.get_by_uid uid
    in
    let authenticated_as =
      Option.map (fun (_id, (_uid, authenticated_as, _active)) -> authenticated_as) r
    in
    Ok (authenticated_as, users)
  in
  let pool = Vif.Server.device sqlite3 server in
  let r = Caqti_miou_unix.Pool.use fn pool in
  let open Vif.Response.Syntax in
  match r with
  | Ok (authenticated_as, users) ->
    let* () = Vif.Response.add ~field:"content-type" "text/html; charset=utf-8" in
    let* () = Vif.Response.with_string req (Template.overview flash authenticated_as users) in
    Vif.Response.respond `OK
  | Error e ->
    Logs.err (fun m -> m "Internal error: %a" pp_error e);
    let* () = Vif.Response.empty in
    Vif.Response.respond `Internal_server_error

let register_get req _server { webauthn; _ } =
  let random_username = "test" in
  let text = Template.register_view (Webauthn.rpid webauthn) random_username in
  let open Vif.Response.Syntax in
  let* () = Vif.Response.add ~field:"content-type" "text/html; charset=utf-8" in
  let* () = Vif.Response.with_string req text in
  Vif.Response.respond `OK

let validate_username username =
  String.for_all (function
      | 'a'..'z' | 'A'..'Z' | '0'..'9'
      | '-' | '_' | '.' -> true
      | _ -> false)
    username

let registration_challenge req server _ =
  let fn username ((module Db : Caqti_miou.CONNECTION) as db) =
    let open Result.Syntax in
    let* () =
      if not (validate_username username) then
        Error `Invalid_username
      else Ok ()
    in
    let* id, userid, credentials =
      Db.with_transaction @@ fun () ->
      let* user = Db.find_opt Sql.User.get_by_name username in
      match user with
      | None ->
        let* user_uid = gen db in
        let* () = Db.exec Sql.User.insert (user_uid, username) in
        let* id = Db.find Sql.last_insert_rowid () in
        Ok (id, user_uid, [])
      | Some (_, (_, _, false)) ->
        Error `In_progress
      | Some (id, (user_uid, _, true)) ->
        let* credentials = Db.collect_list Sql.Credential.credential_ids_for_user id in
        Ok (id, user_uid, credentials)
    in
    let challenge, challenge_b64 = Webauthn.generate_challenge () in
    let* () = Db.exec Sql.Registration_challenge.insert (id, challenge, now ()) in
    Logs.debug (fun m ->
        let tags = Vif.Request.tags req in
        m ~tags "Inserted challenge %S for user uid %S" (Webauthn.challenge_to_string challenge) userid);
    Ok (~challenge:challenge_b64, ~user:(~userid, ~username), ~excludeCredentials:credentials)
  in
  let pool = Vif.Server.device sqlite3 server in
  let open Vif.Response.Syntax in
  match Vif.Request.of_json req with
  | Error `Msg msg ->
    Logs.debug (fun m ->
        let tags = Vif.Request.tags req in
        m ~tags "Bad JSON from client: %s" msg);
    let* () = Vif.Response.with_json req error_jsont "Bad JSON" in
    Vif.Response.respond `Bad_request
  | Ok username ->
    match Caqti_miou_unix.Pool.use (fn username) pool with
    | Error `In_progress ->
      let* () = Vif.Response.with_json req error_jsont "registration already in progress" in
      Vif.Response.respond `Forbidden
    | Error `Invalid_username ->
      let* () =
        Fmt.kstr (Vif.Response.with_json req error_jsont)
          "%a" pp_error `Invalid_username
      in
      Vif.Response.respond `Forbidden
    | Error e ->
      Logs.err (fun m ->
          let tags = Vif.Request.tags req in
          m ~tags "Internal error: %a" pp_error e);
      let* () = Vif.Response.with_json req error_jsont "internal server error" in
      Vif.Response.respond `Internal_server_error
    | Ok registration_challenge ->
      let* () = Vif.Response.with_json req registration_challenge_jsont registration_challenge in
      Vif.Response.respond `OK

let registration_finish req server { webauthn; pk; challenge_lifetime; _ } =
  let fn user_uid registration_response ((module Db : Caqti_miou.CONNECTION) as _db) =
    let open Result.Syntax in
    let* (challenge, registration) =
      Webauthn.register webauthn registration_response
      |> Result.map_error (fun e -> `Unsuccesful e)
    in
    let* () =
      (* TODO: this belongs to a background job? *)
      Db.exec Sql.Registration_challenge.expire (now () - challenge_lifetime)
    in
    Db.with_transaction @@ fun () ->
    Logs.info (fun m ->
        let tags = Vif.Request.tags req in
        m ~tags "Searching for challenge %S for user uid %S" (Webauthn.challenge_to_string challenge) user_uid);
    let* r = Db.find_opt Sql.Registration_challenge.find (user_uid, challenge) in
    let* challenge_id, _ts, user_id, username =
      Option.to_result r
        ~none:`Unknown_challenge
    in
    let* () = Db.exec Sql.Registration_challenge.remove challenge_id in
    let* () = Db.exec Sql.User.activate user_id in
    let { Webauthn.attested_credential_data; sign_count; _ } = registration in
    let { Webauthn.credential_id=cid; public_key=pubkey; _ } = attested_credential_data in
    (* TODO: x5c *)
    let credential = { Sql.Credential.pubkey; cid; sign_count; x5c=None } in
    let* () = Db.exec Sql.Credential.insert (user_id, credential) in
    ignore registration;
    Logs.debug (fun m -> m "Successfully registered %S!" username);
    Ok `Success
  in
  let pool = Vif.Server.device sqlite3 server in
  let open Vif.Response.Syntax in
  match Vif.Request.of_json req with
  | Error `Msg msg | Ok Error `Msg msg ->
    Logs.debug (fun m ->
        let tags = Vif.Request.tags req in
        m ~tags "Bad JSON from client: %s" msg);
    let* () = Vif.Response.with_json req error_jsont "Bad JSON" in
    Vif.Response.respond `Bad_request
  | Ok Ok (user_uid, registration_response) ->
    match Caqti_miou_unix.Pool.use (fn user_uid registration_response) pool with
    | Error e ->
      Logs.err (fun m -> m "Internal error: %a" pp_error e);
      let* () = Vif.Response.with_json req error_jsont "internal server error" in
      Vif.Response.respond `Internal_server_error
    | Ok `Success ->
      let jwt = Jwt.encode pk Jwt.Claims.(empty |> add "user_uid" enc_b64string user_uid) in
      Logs.debug (fun m -> m "Setting cookie %S" jwt);
      let* () = Vif.Cookie.set ~name:"authenticated_as" server req jwt in
      let* () = Vif.Response.add ~field:"content-type" "application/json" in
      let* () = Vif.Response.with_text req "true" in
      Vif.Response.respond `OK

let fake_credential_salt =
  (* Lazy because the RNG needs to be initialized first *)
  lazy (Mirage_crypto_rng.generate 16)

let fake_credentials username =
  (* We hash the username (with a random salt) so we get a stable but
     unpredictable fake credential. *)
  let credential =
    let open Digestif.SHA512 in
    digest_string (username ^ Lazy.force fake_credential_salt) |> to_raw_string
  in
  [ credential ]

let fake_challenge () =
  snd (Webauthn.generate_challenge ())

let authenticate_request req server _ =
  let fn username (module Db : Caqti_miou.CONNECTION) =
    let open Result.Syntax in
    let* r = Db.find_opt Sql.User.get_by_name username in
    match r with
    | None | Some (_, (_, _, false)) ->
      (* Generate a plausible looking credentials and challenge to mitigate
         username enumeration. See §14.6.2 for more information.  *)
      Ok (fake_credentials username, fake_challenge ())
    | Some (user_id, (_uid, _name, true)) ->
      let* credentials = Db.collect_list Sql.Credential.for_user_id user_id in
      let credentials = List.map (fun { Sql.Credential.cid; _ } -> cid) credentials in
      let challenge, challenge_b64 = Webauthn.generate_challenge () in
      let* () = Db.exec Sql.Authentication_challenge.insert (user_id, challenge, now ()) in
      Ok (credentials, challenge_b64)
  in
  let pool = Vif.Server.device sqlite3 server in
  let open Vif.Response.Syntax in
  match Vif.Request.of_multipart_form req with
  | Error (`Invalid_multipart_form | `Not_found _) ->
    Logs.debug (fun m ->
        let tags = Vif.Request.tags req in
        m ~tags "Bad multipart form from client");
    let* () = Vif.Response.with_json req error_jsont "Bad JSON" in
    Vif.Response.respond `Bad_request
  | Ok username ->
    match Caqti_miou_unix.Pool.use (fn username) pool with
    | Error e ->
      Logs.err (fun m ->
          let tags = Vif.Request.tags req in
          m ~tags "Internal error: %a" pp_error e);
      let* () = Vif.Response.with_json req error_jsont "internal server error" in
      Vif.Response.respond `Internal_server_error
    | Ok (credentials, challenge_b64) ->
      let credentials = List.map Base64.(encode_string ~pad:false ~alphabet:uri_safe_alphabet) credentials in
      let* () =
        Vif.Response.with_string req
          (Template.authenticate_view challenge_b64 credentials username)
      in
      let* () = Vif.Response.add ~field:"content-type" "text/html; charset=utf-8" in
      Vif.Response.respond `OK

let stale_challenge challenge_lifetime ts =
  ts + challenge_lifetime < now ()

let check_counter sign_count c =
  (* As per https://w3c.github.io/webauthn/#sctn-sign-counter

     Authenticators that do not implement a signature counter leave the
     signCount in the authenticator data constant at zero.

     [...] In subsequent authenticatorGetAssertion operations, the Relying
     Party compares the stored signature counter value with the new
     signCount value returned in the assertion’s authenticator data. If
     either is non-zero, and the new signCount value is less than or equal
     to the stored value, a cloned authenticator may exist, or the
     authenticator may be malfunctioning, or a race condition might exist
     where the relying party is receiving and processing assertions in an
     order other than the order they were generated at the authenticator.
  *)
  let sign_count_new = c.Sql.Credential.sign_count in
  Int32.unsigned_compare sign_count sign_count_new > 0
  || Int32.(equal zero) sign_count && Int32.(equal zero) sign_count_new

let authenticate_finish req server { webauthn; pk; challenge_lifetime; _ } =
  let tags = Vif.Request.tags req in
  let fn username user_handle id authenticator_data client_data_json signature
      ((module Db : Caqti_miou.CONNECTION) as _db) =
    let open Result.Syntax in
    let* () =
      (* TODO: this belongs to a background job? *)
      Db.exec Sql.Authentication_challenge.expire (now () - challenge_lifetime)
    in
    Db.with_transaction @@ fun () ->
    let id = Base64.(decode_exn ~pad:false ~alphabet:uri_safe_alphabet) id in
    let* r = Db.find_opt Sql.Credential.lookup (username, id) in
    let* user_uid, c =
      match r with
      | None -> Error `Unknown_challenge
      | Some v -> Ok v
    in
    let* () =
      (* §7.2 step 6: verify the userHandle if present *)
      if Option.fold ~none:true ~some:(String.equal user_uid) user_handle then
        Ok ()
      else Error `Unknown_challenge
    in
    let* chal, auth =
      Webauthn.authenticate' webauthn c.pubkey
        ~authenticator_data ~client_data_json ~signature
      |> Result.map_error (fun e -> `Unsuccesful e)
    in
    Logs.debug (fun m -> m ~tags "authenticate %S user present %B user verified %B"
                  username auth.user_present auth.user_verified);
    let* r = Db.find_opt Sql.Authentication_challenge.find (user_uid, chal) in
    let* (chal_id, ts) = Option.to_result ~none:`Unknown_challenge r in
    let* () = Db.exec Sql.Authentication_challenge.remove chal_id in
    let* () =
      if stale_challenge challenge_lifetime ts then
        let () = Logs.debug (fun m -> m "Stale authentication challenge!") in
        Error `Unknown_challenge
      else Ok ()
    in
    if check_counter auth.sign_count c then
      Ok (`Success user_uid)
    else
      (* NOTE: we should do something appropriate, see §6.1.1.
         In this example we just inform the user. *)
      let () =
        Logs.warn (fun m ->
            m ~tags "Authenticator %s for %S failed signature counter check!"
              Base64.(encode_string ~pad:false ~alphabet:uri_safe_alphabet id) username)
      in
      Ok (`Sign_count_failure user_uid)
  in
  let open Vif.Response.Syntax in
  let pool = Vif.Server.device sqlite3 server in
  match Vif.Request.of_json req with
  | Error `Msg msg | Ok Error `Msg msg ->
    Logs.debug (fun m ->
        m ~tags "Bad JSON from client: %s" msg);
    let* () = Vif.Response.with_json req error_jsont "Bad JSON" in
    Vif.Response.respond `Bad_request
  | Ok Ok (username, (~id, ~authenticator_data, ~client_data_json, ~signature, ~user_handle)) ->
    Logs.debug (fun m ->
        Option.iter (m ~tags "Authentication response had user handle %S!")
          user_handle);
    match Caqti_miou_unix.Pool.use (fn username user_handle id authenticator_data client_data_json signature) pool with
    | Error `Unknown_challenge ->
      Logs.debug (fun m -> m ~tags "Unknown challenge");
      let* () = Vif.Response.with_json req error_jsont "Forbidden" in
      Vif.Response.respond `Forbidden
    | Error `Unsuccesful e ->
      Logs.debug (fun m -> m ~tags "WebAuthn error %a" Webauthn.pp_error e);
      let* () = Vif.Response.with_json req error_jsont "Forbidden" in
      Vif.Response.respond `Forbidden
    | Error e ->
      Logs.err (fun m -> m "Internal error: %a" pp_error e);
      let* () = Vif.Response.with_json req error_jsont "internal server error" in
      Vif.Response.respond `Internal_server_error
    | Ok `Success user_uid ->
      let jwt = Jwt.encode pk Jwt.Claims.(empty |> add "user_uid" enc_b64string user_uid) in
      Logs.debug (fun m -> m "Setting cookie %S" jwt);
      let* () = Vif.Cookie.set ~name:"authenticated_as" server req jwt in
      let* () = Vif.Response.with_json req auth_jsont None in
      Vif.Response.respond `OK
    | Ok `Sign_count_failure user_uid ->
      let jwt = Jwt.encode pk Jwt.Claims.(empty |> add "user_uid" enc_b64string user_uid) in
      Logs.debug (fun m -> m "Setting cookie %S" jwt);
      let* () = Vif.Cookie.set ~name:"authenticated_as" server req jwt in
      let* () =
        Vif.Response.with_json req auth_jsont
        @@ Some "Sign count verification failed. Your authenticator might be broken or compromised."
      in
      Vif.Response.respond `OK

let logout req server _env =
  let open Vif.Response.Syntax in
  let* () =
    let cfg = Vif.Cookie.config ~expires:0. ~max_age:0. () in
    Vif.Cookie.set ~cfg ~name:"authenticated_as" server req ""
  in
  let* () = Vif.Response.add ~field:"Location" "/" in
  let* () = Vif.Response.with_string req "You're now logged out!\n" in
  Vif.Response.respond `See_other

let routes =
  let module Jsonts = struct
    open Jsont
    open Result.Syntax

    let challenge_request =
      Object.map ~kind:"ChallengeRequest" Fun.id
      |> Object.mem "username" Jsont.string
      |> Object.finish

    let registration_response =
      let make userid attestation_object client_data_json =
        let+ userid and+ attestation_object and+ client_data_json in
          (userid, { Webauthn.attestation_object; client_data_json })
      in
      Object.map ~kind:"RegistrationFinish" make
      |> Object.mem "userID" dec_b64string_result
      |> Object.mem "attestationObject" dec_b64string_result
      |> Object.mem "clientDataJSON" dec_b64string_result
      |> Object.finish

    let assertion : ((id:string * authenticator_data:string * client_data_json:string * signature:string * user_handle:string option), [`Msg of string]) result t =
      let make typ id response =
        match typ with
        | "public-key" ->
          let+ (client_data_json, authenticator_data, signature, user_handle) = response in
          (~id, ~authenticator_data, ~client_data_json, ~signature, ~user_handle)
        | _ -> Error (`Msg "Illegal AuthenticationResponseJSON type")
      in
      Object.map ~kind:"AuthenticationResponse" make
      |> Object.mem "type" string
      |> Object.mem "id" string
      |> Object.mem "response"
        begin
          let make client_data_json authenticator_data signature user_handle =
            let+ user_handle =
              match user_handle with
              | Some (Result.Error _ as e) -> e
              | Some Ok v -> Ok (Some v)
              | None -> Ok None
            and+ client_data_json and+ authenticator_data and+ signature in
            (client_data_json, authenticator_data, signature, user_handle)
          in
          Object.map ~kind:"AuthenticationAttestationResponseJSON" make
          |> Object.mem "clientDataJSON" dec_b64string_result
          |> Object.mem "authenticatorData" dec_b64string_result
          |> Object.mem "signature" dec_b64string_result
          |> Object.opt_mem "userHandle" dec_b64string_result
          |> Object.finish
        end
      |> Object.finish

    let authentication_response =
      let make username authentication_response =
        let+ authentication_response in
        (username, authentication_response)
      in
      Object.map ~kind:"AuthenticationResponse" make
      |> Object.mem "username" string
      |> Object.mem "assertion" assertion
      |> Object.finish
  end in
  let authenticate_form =
    let open Vif.Multipart_form in
    record Fun.id
    |+ field "username" string
    |> sealr
  in
  let open Vif.Route in
  let open Vif.Uri in
  [ get (rel /?? nil) --> main
  ; get (rel / "register" /?? nil) --> register_get
  ; post (Vif.Type.json_encoding Jsonts.challenge_request)
      (rel / "registration-challenge" /?? nil) --> registration_challenge
  ; post (Vif.Type.json_encoding Jsonts.registration_response)
      (rel / "registration-finish" /?? nil) --> registration_finish
  ; post (Vif.Type.m authenticate_form)
      (rel / "authenticate" /?? nil) --> authenticate_request
  ; post (Vif.Type.json_encoding Jsonts.authentication_response)
      (rel / "authenticate-finish" /?? nil) --> authenticate_finish
  ; post (Vif.Type.any)
      (rel / "logout" /?? nil) --> logout
  ]

let main port host origin database_uri challenge_lifetime =
  match Webauthn.create origin with
  | Error e ->
    Printf.eprintf "Error in provided origin %S: %s\n" origin e;
    exit 1
  | Ok webauthn ->
    let cfg = Vif.config (Unix.ADDR_INET (host, port)) in
    Mirage_crypto_rng_unix.use_default ();
    Miou_unix.run @@ fun () ->
    let private_key, _public_key = Mirage_crypto_ec.P256.Dsa.generate () in
    Caqti_miou.Switch.run @@ fun sw ->
    let env = { webauthn; pk = Jws.Pk.of_private_key_exn (`P256 private_key)
              ; database_uri; sw; challenge_lifetime } in
    let middlewares = Vif.Middlewares.[ authenticated_as ] in
    let devices = Vif.Devices.[ sqlite3; expiry_job ] in
    Vif.run ~cfg ~middlewares ~devices routes env

open Cmdliner

let port =
  let doc = "port" in
  Arg.(value & opt int 5000 & info [ "p"; "port" ] ~doc)

let host =
  let doc = "host" in
  let inet_addr =
    let parse str =
      try Ok (Unix.inet_addr_of_string str)
      with Failure _ -> Error (`Msg "invalid inet-addr")
    and pp = Fmt.of_to_string Unix.string_of_inet_addr in
    Arg.conv ~docv:"INET-ADDR" (parse, pp)
  in
  Arg.(value & opt inet_addr Unix.inet_addr_any & info [ "h"; "host" ] ~doc)

let origin =
  let doc =
    "the webauthn relying party origin - usually protocol://host. \
     defaults to http(s)://localhost(:port)"
  in
  Arg.(value & opt (some string) None & info [ "origin" ] ~doc)

let tls =
  let doc = "Assume TLS is terminated by a proxy. Used to build --origin if not provided." in
  Arg.(value & flag & info [ "tls" ] ~doc)

let verbosity =
  Logs_cli.level

let database_uri =
  let doc = "The sqlite3 database URI to use. The default is an in-memory database." in
  Arg.(value & opt string "sqlite3://" & info [ "database-uri" ] ~doc)

let challenge_lifetime =
  let doc = "The validity lifetime of challenges (in seconds)." in
  Arg.(value & opt int 600 & info [ "challenge-lifetime" ] ~doc)

let term =
  let open Term.Syntax in
  let+ port and+ host and+ origin and+ tls and+ database_uri
  and+ challenge_lifetime and+ level = Logs_cli.level () in
  let origin =
    match origin with
    | Some origin -> origin
    | None ->
      let omit_port = tls && port = 443 || not tls && port = 80 in
      let pfx = if tls then "https://localhost" else "http://localhost" in
      if omit_port then pfx else Printf.sprintf "%s:%u" pfx port
  in
  Logs.set_level level;
  main port host origin database_uri challenge_lifetime

let cmd =
  let info =
    Cmd.info "WebAuthn demo app" ~doc:"WebAuthn demo application"
  in
  Cmd.v info term

let () =
  Logs.set_reporter (Logs.format_reporter ());
  Logs.set_level ~all:false (Some Logs.Debug);
  exit (Cmd.eval cmd)
