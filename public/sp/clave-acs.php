<?php

/**
 * Assertion consumer service handler for clave authentication source SP
 *
 */

namespace SimpleSAML\Module\clave\Auth\Source;

use DateTime;
use SimpleSAML\Utils\HTTP;
use SimpleSAML\Logger;
use SimpleSAML\Module;
use SimpleSAML\Error;
use SimpleSAML\Auth;
use SimpleSAML\Stats;

use SimpleSAML\Module\clave\SPlib;
use SimpleSAML\Module\clave\Tools;

// TODO: creo que esto no es obligtorio. Cuando funcione, probar a quitarlo

// In another display of genius by Clave developers, they force us for
// the acs and logout return endpoints to be the same, so if a logout
// response is received here, we kick it to its proper endpoint


if (isset($_POST['samlResponseLogout'])){
    
    Logger::info('eIDAS - SP.ACS: Accessing SAML 2.0 - eIDAS SP Assertion Consumer Service -- CALLED FOR SLO');

    (new HTTP)->submitPOSTData(Module::getModuleURL('clave/sp/bridge-logout.php'), $_POST);
    //header('Location: '.SimpleSAML\Module::getModuleURL('clave/sp/bridge-logout.php'));
    die();
}







Logger::info('eIDAS - SP.ACS: Accessing SAML 2.0 - eIDAS SP Assertion Consumer Service');


// Get the ID of the AuthSource from the queried URL
if (!array_key_exists('PATH_INFO', $_SERVER)) {
    throw new Error\BadRequest('Missing authentication source ID in assertion consumer service URL');
}
$sourceId = substr($_SERVER['PATH_INFO'], 1);
Logger::debug('Auth Source ID: '.$sourceId);
$source = Auth\Source::getById($sourceId, 'SimpleSAML\Module\clave\Auth\Source\SP');


//Get the AuthSource config
$metadata = $source->getMetadata();
Logger::debug('Metadata on acs:'.print_r($metadata,true));


//Get the hosted SP metadata
$hostedSP = Tools::getString($metadata,'hostedSP', NULL);
if($hostedSP == NULL)
    throw new Error\Exception("'hosted SP' parameter not found in $sourceId Auth Source configuration.");
$spMetadata = Tools::getMetadataSet($hostedSP,"clave-sp-hosted");
Logger::debug('Clave SP hosted metadata: '.print_r($spMetadata,true));


//Get remote IdP metadata
$remoteIdPMeta = $source->getIdPMetadata("");
Logger::debug('Clave IDP remote metadata: '.print_r($remoteIdPMeta,true));





//Get the dialect mode the hosted SP must expect
$SPdialect    = $spMetadata->getString('dialect');
$SPsubdialect = $spMetadata->getString('subdialect');




//Receive SAML Response
if(!isset($_REQUEST['SAMLResponse']))
   	throw new Error\BadRequest('No SAMLResponse POST param received.');

$resp = base64_decode($_REQUEST['SAMLResponse']);
Logger::debug("Received response: ".$resp);



//Here we will accumulate the attributes to be returned to the remote SP
$attributes = array();





//Process the response
$eidas = new SPlib();

if ($SPdialect === 'eidas')
    $eidas->setEidasMode();


//Get the ID of the request that triggered this response
$id = $eidas->getInResponseToFromReq($resp);


//Load the stored state associated with this request
$state = Auth\State::loadState($id, 'clave:sp:req');
Logger::debug('State on ACS:'.print_r($state,true));



//Check that the indicated AuthSource matches the one sotred in the
//state associated to the request
assert('array_key_exists("clave:sp:AuthId", $state)');
if ($state['clave:sp:AuthId'] !== $sourceId) {
    throw new Error\Exception(
        'The authentication source id in the URL does not match the authentication source which sent the request '//.' !== '.$sourceId.print_r($state,true)//.'
    );
}




//List of POST parameters coming in the response that we will forward or turn into attributes (depending on the hosted IdP protocol)
$allowedRespPostParams = Tools::getArray($spMetadata,'sp.post.allowed', array());

//Check if the additionally accepted POST params must be trasferred as
//such in the state or as attributes (so they are processed by the
//SAML2Int IdP)
if(isset($state['idp:postParams:mode'])
    && $state['idp:postParams:mode'] == 'forward'){
    
    //Get allowed post params to be forwarded to the SP
    $forwardedParams = array();
    foreach ($_POST as $name => $value){
        if(in_array($name,$allowedRespPostParams))
            $forwardedParams[$name] = $value;
    }
    $state['idp:postParams'] = $forwardedParams;
    
}else{
    //Add additional post params as attributes on the response (it is
    //expected that these params will be promoted to attrs in the future)
    // Como lista de valores, igual que el resto de atributos: con una cadena suelta, Session::doLogin()
    // avisa en PHP 8 (foreach sobre una cadena). En la respuesta al SP sale igual (un AttributeValue).
    foreach ($_POST as $name => $value){
        if(in_array($name,$allowedRespPostParams))
            $attributes[$name] = is_array($value) ? array_values($value) : array($value);
    }
}




//Which are the possible Issuers of the received response
// * Warning! issuer is variable when authenticating on stork (they put
// * the country code of origin of the citizen in there). Also in Clave,
// * it includes the chosen IdP
$expectedIssuers = NULL;


//Add the certificate(s) of the remote IdP to validate the signature and (possibly) decrypt the assertion
//We support the old single entry, and also the new list of certificates
$keys = Tools::getArray($remoteIdPMeta,'keys',NULL);
if($keys !== NULL){
    foreach($keys as $key){
        //Here we should be selecting signature/encryption certs, but
        //as the library uses the same ones for both purposes, we just
        //ignore this check.
        if(!$key['X509Certificate'] || $key['X509Certificate'] == "")
            continue;
        
        $eidas->addTrustedCert($key['X509Certificate']);
    }
}

$certData = Tools::getString($remoteIdPMeta,'certData', NULL);
if($certData !== NULL){
    Logger::debug("Remote IdP Certificate as stored in the metadata (legacy parameter): ".$certData);
    $eidas->addTrustedCert($certData);
}






$eidas->setValidationContext($id,
                             $state['clave:sp:returnPage'],
                             $expectedIssuers,
                             $state['clave:sp:mandatoryAttrs']);

//Expect encrypted assertions and try to decrypt them with the SP
//private key, also, don't ignore any existing plain assertion (this
//may change in the future)
$spkeypem  = Tools::readCertKeyFile(Tools::getString($spMetadata,'privatekey', NULL));
$expectEncrypted = Tools::getBoolean($spMetadata,'assertions.encrypted', true);
$onlyEncrypted   = Tools::getBoolean($spMetadata,'assertions.encrypted.only', false);

$eidas->setDecipherParams($spkeypem,$expectEncrypted,$onlyEncrypted);
//Logger::debug("Private Key loaded from hosted SP metadata: ".$spkeypem);



//Validate the response
$eidas->validateStorkResponse($resp);



//RelayState to return to the remote SP. This must be done BEFORE the
//success/error branches: on a failed status the state is passed to
//Auth\State::throwException() and the error Response is built from
//$state['saml:RelayState']. If it were only restored on success, error
//Responses would carry the placeholder sent to the remote IdP
//("RS_held_at_Bridge") instead of the SP's original RelayState, and the
//SP could not match the Response to its request.
//The dummy RelayState we add for Clave 2.0 when the SP sent none is
//ignored, so the SP gets back what it sent (nothing).
if(isset($_POST['RelayState'])
   && $_POST['RelayState'] !== \SimpleSAML\Module\clave\Auth\Source\SP::DUMMY_RELAYSTATE)
    $state['saml:RelayState'] = $_POST['RelayState'];

// If the remote IDP or SP needed the Relay State to be stopped
// here and returned back, we get it from the state and send it
// back, ignoring the one that was propagated
Logger::debug('------------------------is there a held relay state?');
if (isset($state['saml:HeldRelayState'])){
    Logger::debug('------------------------Sure. Held relay state: '.$state['saml:HeldRelayState']);
    $state['saml:RelayState'] = $state['saml:HeldRelayState'];
    Logger::debug('------------------------set held relay state: '.$state['saml:RelayState']);
}



//Authentication was successful
$statusInfo = "";
if($eidas->isSuccess($statusInfo)){
    Logger::info("Authentication Successful");

    //TODO: this in only specific for clave 1.0 maybe for clave-2.0 keep an eye and add it
    if($SPsubdialect === "clave-1.0"){
        //Add the Issuer as an attribute (as it tells which idpp was used)
        Logger::debug('Adding issuer as attribute usedIdP:'.$eidas->getRespIssuer());
        $attributes['usedIdP'] = array($eidas->getRespIssuer());
    }
    
    
    
    //Add to the returned attributes, the attributes that came on the response
    $attributes = array_merge($attributes, $eidas->getAttributes());
    
    
    
    //Log for statistics: received successful Response from remote clave IdP
    $statsData = array(
        'spEntityID' => Tools::getString($spMetadata,'entityID', NULL),
        'idpEntityID' => $eidas->getRespIssuer(),
        'protocol' => 'saml2-'.$SPdialect,
    );
    if (isset($state['saml:AuthnRequestReceivedAt'])) {
        $statsData['logintime'] = microtime(TRUE) - $state['saml:AuthnRequestReceivedAt'];
    }
    Stats::log('clave:sp:Response', $statsData);
    

    //Data needed to process the response // TODO: this is specific for this AuthSource. Harmonise with the others, so I can support standard SAML authsource (or offer two ways and try both of them)
    
    //SAML standard return state values
    //(RelayState is set above, before the success/error branches)

    $authInstant = new DateTime($eidas->getAuthnInstant()); 
    $state['AuthnInstant'] = $authInstant->getTimestamp(); //Integer required
    $state['saml:Binding'] = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    if( $eidas->getAuthnContextClassRef() != null
    && $eidas->getAuthnContextClassRef() != "")
        $state['saml:AuthnContextClassRef'] =  $eidas->getAuthnContextClassRef();
    
    
    //Set the nameID of the response
    $nameID = $eidas->getRespNameID();
    if($nameID !== null && $nameID !== '')
        $state['saml:sp:NameID'] = $nameID;

    //Set the nameIDFormat
    $nameIDFormat = $eidas->getRespNameIDFormat();
    if($nameIDFormat !== null && $nameIDFormat !== '')
        $state['saml:NameIDFormat'] = $nameIDFormat;
    


    //eIDAS specific
    $state['eidas:attr:names']     = $eidas->getAttributeNames(); //Gets a dict of friendlyNames - Names
    $state['eidas:raw:assertions'] =  $eidas->getRawAssertions();
    $state['eidas:raw:status']     =  $eidas->generateStatus($statusInfo);
    $state['eidas:status']         =  array(
        'MainStatusCode' => $statusInfo['MainStatusCode'],
        'SecondaryStatusCode' => $statusInfo['SecondaryStatusCode'],
        'StatusMessage' => $statusInfo['StatusMessage'],
    );






    // We also build a rich object with information from the assertion for the Clave IdP
    $respAssertions = $eidas->getAssertions();
    $assertionsData = array();

    foreach ($respAssertions as $respAssertion){
        $assertionData = array();

        if(isset($respAssertion['ID']))   // TODO: recycle assertionID or set new (don't set)?
            $assertionData['ID'] = $respAssertion['ID'];

        if(isset($respAssertion['Issuer']))
            $assertionData['Issuer'] = $respAssertion['Issuer'];

        if(isset($respAssertion['AuthnStatement']['AuthnInstant']))
            $assertionData['AuthnInstant'] = $respAssertion['AuthnStatement']['AuthnInstant'];

        if(isset($respAssertion['AuthnStatement']['AuthnContext'])) {
            $assertionData['AuthnContextClassRef'] = $respAssertion['AuthnStatement']['AuthnContext'];
            //$assertionData['AuthnContextClassRef'] = $state['saml:AuthnContextClassRef'];
        }

        // --- Setting the NameID ---
        if(isset($respAssertion['Subject']['NameID'])) {
            $assertionData['NameID'] = $respAssertion['Subject']['NameID'];
            $assertionData['NameIDFormat'] = SPlib::NAMEID_FORMAT_PERSISTENT;
            if(isset($respAssertion['Subject']['NameFormat']))
                $assertionData['NameIDFormat'] = $respAssertion['Subject']['NameFormat'];
            if(isset($respAssertion['Subject']['NameQualifier']))
                $assertionData['NameQualifier'] = $respAssertion['Subject']['NameQualifier'];
        }

        // Hosted SP can define an attribute that is the ID attribute, we put that value on the nameID
        $idAttrName = Tools::getString($spMetadata,"idAttribute", NULL);

        //Set the NameID from the eIDAS ID attribute
        if ($idAttrName !== NULL){
            foreach($assertionData['attributes'] as $attr) {
                if ($attr['friendlyName'] == $idAttrName
                    || $attr['name'] == $idAttrName) {
                    $assertionData['NameID'] = $attr['values'][0];  # Add
                    break;
                }
            }
        }

        // --- Attributes ---
        $assertionData['attributes'] = array();
        foreach($respAssertion['Attributes'] as $attr) {

            $assertionData['attributes'] [] = array(
                'values' => $attr['values'],
                'friendlyName' => $attr['friendlyName'],
                'name' => $attr['Name'],
            );
        }

        // --- Conditions ---  // TODO: get this from the remote SP req
        //if(isset())
        //    $assertionData['Address'] = ;
        if(isset($state['saml:ConsumerURL']))
            $assertionData['Recipient'] = $state['saml:ConsumerURL'];
        if(isset($state['eidas:requestData']['issuer'])
            && $state['eidas:requestData']['issuer'] != NULL
            && $state['eidas:requestData']['issuer'] !== "")
            $assertionData['Audience'] = $state['eidas:requestData']['issuer']; // entityId del remote SP
        else // On Java Clave 2 Kit, request carries no entityID, but complains of not having an audience url. Read the entityID from SP remote metadata.
            // Entities like this will need to have the spName on the array key but the proper url (mainly the acs url) on the 'entityID' field.. Example:
            // $metadata['Q3150012G_U03500001;DEMO-SP'] = array (
            //    'entityID' => 'https://some.domain.es/SP2/ReturnPage',
            // Correction: using this field caused undesired interactions.
            // Since this is a dirty workaround, let's use a dirty new field: "Audience"
            if(isset($state['SPMetadata']['entityID']))
                $assertionData['Audience'] = $state['SPMetadata']['Audience']; // TODO: Ojo. en minúsculas. Si cambia el campo, cambiar.  entityId del remote SP en los metadatos
        if(isset($state['saml:RequestId']))
            $assertionData['InResponseTo'] = $state['saml:RequestId'];


        $assertionsData []= $assertionData;
    }

    $state['eidas:struct:assertions'] = $assertionsData;





    //Pass the response state to the WebSSO SP
    $source->handleResponse($state, Tools::getString($remoteIdPMeta,'entityID', ''), $attributes);
}





//Else, it was an Authentication Error


//Build the Response Status to be returned in the state (and in case of error)
if($statusInfo['MainStatusCode'] == SPlib::ATST_NOTAVAIL){
    //For some reason, Clave may not return a main status code. In that case, we set responder error // TODO: make this conditional to the dialect?
    $statusInfo['MainStatusCode'] = SPlib::ST_RESPONDER;
}



//Log for statistics: received failed Response from remote clave IdP
$statsData = array(
    'spEntityID' => Tools::getString($spMetadata,'entityID', NULL),
    'idpEntityID' => $eidas->getRespIssuer(),
    'protocol' => 'saml2-'.$SPdialect,
    'error' => array(
        'Code' => $statusInfo['MainStatusCode'],
        'SubCode' => $statusInfo['SecondaryStatusCode'],
        'Message' => $statusInfo['StatusMessage'],
    ),
);
if (isset($state['saml:AuthnRequestReceivedAt'])) {
    $statsData['logintime'] = microtime(TRUE) - $state['saml:AuthnRequestReceivedAt'];
}
Stats::log('clave:sp:Response:error', $statsData);




//Forward the Clave IdP error to our remote SP, keeping its status codes
//(main code, subcode such as AuthnFailed/RequestDenied, and message), so
//the SP can tell a cancelled/failed authentication from a technical error.
//A generic exception would be turned into a bare Responder status with
//the exception class name in the message.
$mainStatus = $statusInfo['MainStatusCode'] ?? '';
if($mainStatus === '' || $mainStatus === SPlib::ATST_NOTAVAIL)
    $mainStatus = SPlib::ST_RESPONDER;
$subStatus = $statusInfo['SecondaryStatusCode'] ?? NULL;
if($subStatus === '')
    $subStatus = NULL;
$statusMessage = $statusInfo['StatusMessage'] ?? NULL;
Auth\State::throwException($state,
                           new \SimpleSAML\Module\saml\Error($mainStatus, $subStatus, $statusMessage));


assert('FALSE');
