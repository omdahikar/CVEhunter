require('../../../../utility/utility.php');



$email=get_safe_value($con,$_POST['email']);
$password=password_hash($pass, PASSWORD_DEFAULT);

mysqli_query($con,"insert into sellers (password,mobile,email,status,is_new) values ('$password','$mobile','$email','1','1')");
echo 1;