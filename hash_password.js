const bcrypt = require("bcrypt");

// <<< 1. CHANGE THIS TO YOUR DESIRED AUTHOR PASSWORD >>>
const plaintextPassword = 'iwtbg'; 

// <<< 2. CHANGE THIS TO YOUR DESIRED AUTHOR USERNAME >>>
const authorUsername = 'iwtbg';

const saltRounds = 10; 
const hashedPassword = bcrypt.hashSync(plaintextPassword, saltRounds);

// 3. Construct the full SQL INSERT statement
const sqlCommand = 
`
-------------------------------------------------------------------------------------------------
-- SQL COMMAND TO COPY AND PASTE INTO DB BROWSER FOR SQLITE (Execute SQL Tab)
-------------------------------------------------------------------------------------------------
INSERT INTO users (username, password) 
VALUES ('${authorUsername}', '${hashedPassword}');
-------------------------------------------------------------------------------------------------
`;

console.log(sqlCommand);

console.log(`\n\nConfirmation: The username is '${authorUsername}' and the plaintext password is '${plaintextPassword}'.`);
console.log('Use these credentials to log in after running the SQL command.');
