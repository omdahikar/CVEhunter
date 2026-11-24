//Begin Set Site Theme Logic
var sites2K=['dev.stats.2kleague.nba.com','qa.stats.2kleague.nba.com','stats.2kleague.nba.com','2kleague-dev.nba.com','76ersgc-dev.nba.com','blazer5gaming-dev.nba.com','blazersgaming-dev.nba.com','bucksgaming-dev.nba.com','cavslegion-dev.nba.com','celticscrossover-dev.nba.com','grizzgaming-dev.nba.com','hawkstalon-dev.nba.com','heatcheck-dev.nba.com','jazzgaming-dev.nba.com','kingsguard-dev.nba.com','knicksgaming-dev.nba.com','lakersgaming-dev.nba.com','magicgaming-dev.nba.com','mavsgaming-dev.nba.com','netsgc-dev.nba.com','pacersgaming-dev.nba.com','pistonsgt-dev.nba.com','raptorsuprising-dev.nba.com','twolvesgaming-dev.nba.com','warriorsgs-dev.nba.com','wizardsdg-dev.nba.com','2kleague-qa.nba.com','76ersgc-qa.nba.com','blazer5gaming-qa.nba.com','blazersgaming-qa.nba.com','bucksgaming-qa.nba.com','cavslegion-qa.nba.com','celticscrossover-qa.nba.com','grizzgaming-qa.nba.com','hawkstalon-qa.nba.com','heatcheck-qa.nba.com','jazzgaming-qa.nba.com','kingsguard-qa.nba.com','knicksgaming-qa.nba.com','lakersgaming-qa.nba.com','magicgaming-qa.nba.com','mavsgaming-qa.nba.com','netsgc-qa.nba.com','pacersgaming-qa.nba.com','pistonsgt-qa.nba.com','raptorsuprising-qa.nba.com','twolvesgaming-qa.nba.com','warriorsgs-qa.nba.com','wizardsdg-qa.nba.com'];

$(document).ready(function(){
    setBranding();
});

function setBranding(){
    // Determine hostname and then set the appropriate CSS Theme
    if ($.inArray(window.location.hostname, sites2K) !== -1){
        //2K League
        $('.header-image').children('img').attr('src', 'img/2k-logo.png');
        if(document.documentElement.hasAttribute('theme')){
            document.documentElement.removeAttribute('theme');
        }
        else{
            document.documentElement.setAttribute('theme', '2k');
        }
    }
    else if ($.inArray(window.location.hostname, sites2K) === -1 && window.location.hostname.indexOf('.wnba') >= 0){
        //WNBA
        $('.header-image').children('img').attr('src', 'img/wnba-logo.png');
        if(document.documentElement.hasAttribute('theme')){
            document.documentElement.removeAttribute('theme');
        }
        else{
            document.documentElement.setAttribute('theme', 'wnba');
        }
    }
    else if ($.inArray(window.location.hostname, sites2K) === -1 && window.location.hostname.indexOf('gleague') >= 0){
        //G League
        $('.header-image').children('img').attr('src', 'img/gleague-logo.png');
        if(document.documentElement.hasAttribute('theme')){
            document.documentElement.removeAttribute('theme');
        }
        else{
            document.documentElement.setAttribute('theme', 'gl');
        }
    }
    else if ($.inArray(window.location.hostname, sites2K) === -1 && window.location.hostname.indexOf('bal') >= 0){
        //BAL
        $('.header-image').children('img').attr('src', 'img/bal-logo.png');
        if(document.documentElement.hasAttribute('theme')){
            document.documentElement.removeAttribute('theme');
        }
        else{
            document.documentElement.setAttribute('theme', 'bal');
        }
    }
    else {
        //Default - NBA
        document.documentElement.removeAttribute('theme');
    }

}

$(".login-form").validate({
    rules: {
        username: {
            required: true,
            minlength: 4
        },
        password: {
            required: true,
            minlength: 5
        }
    },
    //For custom messages
    messages: {
        username: {
            required: "Enter a username",
            minlength: "Enter at least 4 characters"
        }
    },
    errorElement: 'div',
    errorPlacement: function (error, element) {
        var placement = $(element).data('error');
        if (placement) {
            $(placement).append(error)
        } else {
            error.insertAfter(element);
        }
    },
    submitHandler: function (form){
        var username = $('#username').val();
        var password = $('#password').val();
        var hostname = $(location).attr('hostname');
        var site = $.urlParam('site');
        var dataString = 'username=' + username + '&password=' + password;
        var domain = "";

        if (site.indexOf('.nba.com') >= 0){
            domain = "nba.com";
        }
        if (site.indexOf('.wnba.com') >= 0){
            domain = "wnba.com";
        }
        console.log(domain);
        $.ajax({
            type: "POST",
            url: "submit.php?domain="+domain,
            data: dataString,
            cache: false,
            success: function (html) {
                Materialize.toast(html, 4000);
                if ( html.indexOf("Success") >= 0 ){
                    setTimeout(function() { window.location.replace('https://' + site); }, 1000);
                }
            }
        });
    }
});

if (window.location.href.indexOf("mobilefeeddocs.nba.com") > -1){
    $('.contact-text').css({"display":"block"});
}

$.urlParam = function(name){
	var results = new RegExp('[\?&]' + name + '=([^&#]*)').exec(window.location.href);
	return results[1] || 0;
}